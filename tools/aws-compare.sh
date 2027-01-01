#!/usr/bin/env bash
# Сравнение WS-OS и Linux с nginx на EC2 на одной и той же работе (этап 11а):
#   - за обоими — один и тот же файл Bun (musl) и одно приложение
#     userland/js/load.js, по одному экземпляру;
#   - одна цепочка TLS (самоподписанный P-256), новые серверы одного типа;
#   - у nginx выключен журнал запросов (у WS-OS его тоже нет), включены
#     keep-alive к Bun и X-Forwarded-*, как у входной точки;
#   - статика: у nginx — файл (sendfile), у WS-OS — кэш ответов входной точки;
#   - клиент один, цели чередуются (tools/web-compare.py);
#   - машины — в своей сети с IPv6: часть сценариев идёт по нему.
# IDLE_B=16 — ещё одна машина WS-OS, в образе которой свободных соединений с
# программой (GATEWAY_UPSTREAM_IDLE) столько, а не IDLE_A (128).
# TREE_B=КАТАЛОГ — ещё одна машина WS-OS, собранная из другого дерева исходников
# (до и после правки ядра); с IDLE_B — и с другим пределом.
# SCEN='выражение' — только сценарии с подходящими именами.
#
#   tools/aws-compare.sh [ТИП]   ТИП — m7i-flex.large по умолчанию;
#                                CLIENT (c7i-flex.large), ROUNDS (5), SECS (8);
#                                HOLD=1 — перед замером стенд ждёт файла
#                                compare.*/go (не дольше часа): ручной разбор
#
# Итог — out/aws/compare.*/{env,result}.txt. Ресурсы удаляются в конце, в том
# числе после ошибки. Запускать из WSL или Linux; ключи AWS — tools/aws.py.
set -euo pipefail
cd "$(dirname "$0")/.."
type=${1:-m7i-flex.large}
client=${CLIENT:-c7i-flex.large}
aws() { python3 -I tools/aws.py "$@"; }
mkdir -p out/aws
work=$(mktemp -d out/aws/compare.XXXXXX)
declare -A sid=() spriv=()
cleanup() {
    rc=$?
    for k in "${!sid[@]}"; do aws console "${sid[$k]}" >"$work/$k.com1" 2>/dev/null || true; done
    LC_ALL=C.UTF-8 tools/aws-ena.sh down || rc=1
    rm -rf "$work/keys" "$work/config"
    echo "журналы: $work"
    exit $rc
}
trap cleanup EXIT
set -E
trap 'echo "aws-compare: ошибка в строке $LINENO: $BASH_COMMAND" >&2' ERR

key=$HOME/.ssh/wsos_aws
[[ -f $key ]] || ssh-keygen -q -t ed25519 -N "" -C wsos-aws-bench -f "$key"
ssh_opts=(-i "$key" -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$work/known"
          -o LogLevel=ERROR -o ConnectTimeout=10 -o ServerAliveInterval=15)
on() { local host=$1; shift; ssh "${ssh_opts[@]}" "ec2-user@$host" "$@"; }
wait_ssh() {
    for _ in $(seq 60); do on "$1" true 2>/dev/null && return 0; sleep 5; done
    echo "нет SSH на $1" >&2; return 1
}

# --- Общее: сертификат, Bun, приложение. ---
mkdir -p "$work/config/ssh" "$work/config/tls/site" "$work/keys"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=wsos.test \
    -addext subjectAltName=DNS:wsos.test,DNS:nginx.test,DNS:wsosb.test \
    -keyout "$work/config/tls/site/key.pem" -out "$work/config/tls/site/cert.pem" 2>/dev/null
for k in host_ed25519 client; do
    ssh-keygen -q -t ed25519 -N '' -C "wsos-aws-compare-$k" -f "$work/keys/$k"
done
cp "$work/keys/client.pub" "$work/keys/authorized_keys"
python3 -I tools/ssh-keys.py host-seed "$work/keys/host_ed25519" >"$work/config/ssh/host_ed25519"
tls_bin=$(tools/tls-rs.sh)
rootfs=$(TLS_BIN=$tls_bin ROOTFS=$work/rootfs tools/bun-rootfs.sh)
rootfs_abs=$(realpath "$rootfs")

# --- Клиент и nginx: до сборки образа, чтобы ошибки пакетов были сразу. ---
prefix=$(aws vpc "$type" "$client")
net6=${prefix%::/64}
gid=$(aws group 22)
keyname=$(aws key "$key.pub")
read -r _ cpub _ < <(AWS_IPV6=$net6::10 aws launch linux "$client" "$gid" "$keyname")
read -r _ npub npriv < <(AWS_IPV6=$net6::11 aws launch linux "$type" "$gid" "$keyname")
wait_ssh "$cpub"; wait_ssh "$npub"
on "$cpub" "sudo dnf install -q -y httpd-tools nghttp2 >/dev/null && h2load --version"
on "$npub" "sudo dnf install -q -y nginx >/dev/null && sudo mkdir -p /opt/bun /etc/nginx/tls"
tar -C "$rootfs" -c . | on "$npub" "sudo tar -C /opt/bun -x"
tar -C "$work/config/tls/site" -c . | on "$npub" "sudo tar -C /etc/nginx/tls -x --no-same-owner"
on "$npub" "cat >/tmp/asset.py" <tools/bench/asset.py
on "$npub" "sudo bash -s" <<'EOF'
set -eu
python3 /tmp/asset.py /srv/www/asset 1 64 512 1024 && chmod -R a+rX /srv/www
cat >/etc/nginx/nginx.conf <<'CONF'
user nginx;
worker_processes auto;
worker_rlimit_nofile 65536;
pid /run/nginx.pid;
error_log /var/log/nginx/error.log;
events { worker_connections 8192; }
http {
    access_log off;
    client_body_buffer_size 2m;
    client_max_body_size 64m;
    sendfile on;
    tcp_nopush on;
    tcp_nodelay on;
    keepalive_requests 1000000;
    open_file_cache max=100;
    upstream app { server 127.0.0.1:3000; keepalive 128; }
    server {
        listen 80 backlog=4096;
        listen [::]:80 backlog=4096;
        listen 443 ssl backlog=4096;
        listen [::]:443 ssl backlog=4096;
        http2 on;
        server_name nginx.test nginx-plain.test nginx6.test nginx6-plain.test;
        ssl_certificate /etc/nginx/tls/cert.pem;
        ssl_certificate_key /etc/nginx/tls/key.pem;
        location /asset/ {
            root /srv/www;
            default_type text/plain;
            add_header Cache-Control "public, max-age=300";
        }
        location / {
            proxy_pass http://app;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_set_header Host $host;
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-Forwarded-Proto $scheme;
        }
    }
}
CONF
cat >/opt/stat.py <<'PY'
from http.server import BaseHTTPRequestHandler, HTTPServer
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        b = open("/proc/stat", "rb").read()
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass
HTTPServer(("", 8081), H).serve_forever()
PY
systemd-run -q --unit=app -p RootDirectory=/opt/bun -p MountAPIVFS=yes -p LimitNOFILE=65536 -E PORT=3000 /bin/bun /app/load.js
systemd-run -q --unit=stat python3 /opt/stat.py
nginx -t -q && systemctl start nginx
for _ in $(seq 30); do curl -sf -o /dev/null http://127.0.0.1/ && exit 0; sleep 1; done
journalctl -u app --no-pager | tail; exit 1
EOF
echo "nginx с Bun отвечает"

# --- WS-OS: образ на машину (адрес IPv6 задан в манифесте: EC2 раздаёт его по
# DHCPv6, которого в ядре нет; шлюз — из объявлений маршрутизатора). ---
wsos() { # ИМЯ АДРЕС6 СВОБОДНЫХ_СОЕДИНЕНИЙ [ДЕРЕВО]
    local name=$1 ami abs=$PWD/$work
    cat >"$work/$name.toml" <<EOF
ipv6_address = "$2/64"
slaac = true

[program.app]
command = ["/bin/bun", "/app/load.js"]
profile = "bun"
port = 3000

[program.tls]
command = ["/bin/wsos-tls"]
profile = "tls"
tls = true
seal = true
kernel_heap_kib = 49152
# Вся нагрузка стенда — с одного адреса: с обычными пределами на адрес (4
# рукопожатия, 32 соединения) из 16 соединений h2load работали 4.
env = ["MAX_HANDSHAKES_PER_IP=64", "MAX_CONNS_PER_IP=256"]

[server.site]
server_name = ["$name.test", "${name}6.test"]
ssl_certificate = "file"
proxy_pass = "app"
proxy_cache = true

[server.plain]
server_name = ["$name-plain.test", "${name}6-plain.test"]
ssl_certificate = "off"
proxy_pass = "app"
proxy_cache = true
EOF
    # Каталог сборки у второго дерева свой: cargo различает деревья по времени
    # файлов, а не по пути, и собрал бы ядро с библиотеками первого. Слой с
    # терминатором TLS — тоже свой: иначе у обеих машин он был бы из первого.
    (cd "${4:-.}" && if [[ -n ${4:-} ]]; then
        export WSOS_TARGET_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/wsos/target-b"
        unset WSOS_TLS_TARGET_DIR
        tls_b=$(tools/tls-rs.sh)
        rootfs_abs=$abs/$name.rootfs
        cp -a "$abs/rootfs" "$rootfs_abs"
        for f in tls acme out; do cp "$(dirname "$tls_b")/wsos-$f" "$rootfs_abs/bin/wsos-$f"; done
    fi &&
        WSOS_SSH_DIR=$abs/keys WSOS_TEST_ROUTES=1 WSOS_TRUST_GATEWAY=0 WSOS_TRUST_NET=172.31.0.0/16,$prefix \
        WSOS_GATEWAY_UPSTREAM_IDLE=$3 PROFILE=release FIRMWARE=uefi OUT="$abs/$name.img" ROOTFS="$rootfs_abs" \
        MANIFEST="$abs/$name.toml" SECRETS="$abs/config" tools/build.sh >/dev/null)
    ami=$(aws upload "$work/$name.img" "wsos-compare-$name-$(date -u +%Y%m%d-%H%M%S)")
    read -r "sid[$name]" _ "spriv[$name]" _ < <(AWS_IPV6=$2 aws launch "$ami" "$type" "$gid")
}
names=(wsos)
wsos wsos "$net6::20" "${IDLE_A:-128}"
if [[ -n ${IDLE_B:-}${TREE_B:-} ]]; then
    names+=(wsosb)
    wsos wsosb "$net6::21" "${IDLE_B:-${IDLE_A:-128}}" "${TREE_B:-}"
fi
on "$cpub" "cat >/tmp/web-compare.py" <tools/web-compare.py
{
    echo "$(date -u +%FT%TZ) сервер $type, клиент $client, Bun $(on "$npub" "sudo chroot /opt/bun /bin/bun --version") (musl) у обоих"
    on "$npub" 'echo "Linux: $(uname -r), $(nginx -v 2>&1), $(openssl version)"'
    on "$cpub" "bash -s" <<EOF
set -u
sudo sysctl -qw net.ipv4.ip_local_port_range="10000 65000" net.ipv4.tcp_tw_reuse=1
sudo tee -a /etc/hosts >/dev/null <<HOSTS
$npriv nginx.test nginx-plain.test
$net6::11 nginx6.test nginx6-plain.test
$(for k in "${names[@]}"; do echo "${spriv[$k]} $k.test $k-plain.test"; done)
$net6::20 wsos6.test wsos6-plain.test
$net6::21 wsosb6.test wsosb6-plain.test
HOSTS
for k in ${names[*]}; do
    for h in \$k \${k}6; do
        for i in \$(seq 60); do curl -skf --max-time 3 -o /dev/null https://\$h.test/ && break; sleep 5; done
    done
done
h2load --version
head -c 1048576 /dev/urandom >/tmp/up.bin
for k in ${names[*]} nginx; do
    echo "== \$k"
    curl -ski https://\$k.test/ | tr -d '\r'
    for u in https://\$k.test http://\$k-plain.test https://\${k}6.test http://\${k}6-plain.test; do for n in 1 64 512; do
        curl -sk \$u/asset/\$n >/dev/null
        echo "\$u/asset/\$n \$(curl -sk -w '%{http_code}' -o /tmp/a \$u/asset/\$n) \$(sha256sum </tmp/a | cut -c1-16)"
    done; done
    for u in http://\$k-plain.test http://\${k}6-plain.test; do
        [[ \$(curl -s --data-binary @/tmp/up.bin \$u/echo) == "1048576 \$(sha256sum </tmp/up.bin | cut -d' ' -f1)" ]] && echo "загрузка \$u: цела" || echo "загрузка \$u: ИСКАЖЕНА"
    done
    curl -skI -X GET https://\$k.test/asset/1 | tr -d '\r'
    h2load --h1 -n 20 -c 2 https://\$k.test/ | grep -E "TLS Protocol|Cipher|Temp Key|Application protocol|status codes"
    h2load -n 20 -c 2 https://\$k.test/ | grep -E "Application protocol|status codes"
done
EOF
} | tee "$work/env.txt"
[[ $(grep -oE "/asset/[0-9]+ 200 [0-9a-f]+" "$work/env.txt" | sort | uniq -c | awk -v n=$((4 * (${#names[@]} + 1))) '$1 == n' | wc -l) == 3 ]] ||
    { echo "статика у серверов различается" >&2; exit 1; }
[[ $(grep -c "^загрузка .*: цела" "$work/env.txt") == $((2 * (${#names[@]} + 1))) ]] || { echo "загрузка искажена" >&2; exit 1; }
if [[ ${HOLD:-0} == 1 ]]; then
    echo "HOLD $work клиент $cpub, nginx $npub / $npriv, WS-OS ${spriv[*]}, IPv6 $prefix"
    for _ in $(seq 720); do [[ -e $work/go ]] && break; sleep 5; done
    on "$cpub" "cat >/tmp/web-compare.py" <tools/web-compare.py
fi
on "$cpub" "SCEN='${SCEN:-}' python3 -I /tmp/web-compare.py ${ROUNDS:-5} ${SECS:-8} ${spriv[wsos]} $npriv ${spriv[wsosb]:-}" | tee "$work/result.txt"
