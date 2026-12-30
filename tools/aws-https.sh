#!/usr/bin/env bash
# HTTPS на EC2 с сертификатом Let's Encrypt (staging) по ACME:
# имя — IP.sslip.io (Elastic IP, выделенный до сборки образа), проверка
# HTTP-01 через порт 80 ядра. Затем замер HTTPS изнутри VPC против nginx.
#
#   tools/aws-https.sh [ТИП]   сервер (по умолчанию m7i-flex.large); клиент —
#                              CLIENT (c7i-flex.large); NGINX=0 — без nginx;
#                              WSOS_AP_MIN_RUN_US — порог ухода потока на
#                              другое ядро (kernel/src/smp.rs), в сборку образа;
#                              PROFILE_CPU0=1 — профиль CPU 0 по сценариям
#                              (tools/profile.py)
#
# В конце — профиль под нагрузкой (tools/load-profile.py): простой CPU 0 и на
# запрос — время кода программ на CPU 0 и на других ядрах, вызовы, кадры.
#
# Образ: /data на пустом томе EBS (/dev/sdf, `ebs sdf`: ключ учётной записи
# ACME и сертификат), приложение Bun (userland/js/load.js), терминатор TLS на Rust,
# клиент ACME (/bin/wsos-acme, outbound только к staging Let's Encrypt),
# сервер с ssl_certificate = "acme" и редиректом на HTTPS. Сертификатов в
# образе нет. Staging-сертификат браузеры не примут: проверяются имя и
# издатель «(STAGING)».
#
# Порты 80 и 443 сервера открыты всем (проверка HTTP-01 идёт с разных
# адресов), SSH — только с адреса этой машины. Ключи SSH — одноразовые. Все
# ресурсы (машины, адрес, AMI, снимки, группа, ключ) удаляются в конце, в том
# числе после ошибки. Запускать из WSL или Linux; ключи AWS — как у tools/aws.py.
set -euo pipefail
cd "$(dirname "$0")/.."

type=${1:-m7i-flex.large}
client=${CLIENT:-c7i-flex.large}
nginx=${NGINX:-1}
aws() { python3 -I tools/aws.py "$@"; }
mkdir -p out/aws
work=$(mktemp -d out/aws/https.XXXXXX)
out=$work/bench.txt
cleanup() {
    rc=$?
    [[ -n ${sid:-} ]] && aws console "$sid" >>"$work/server.com1" 2>/dev/null || true
    LC_ALL=C.UTF-8 tools/aws-ena.sh down || rc=1
    rm -f "$work"/keys/{host_ed25519,client}{,.pub} "$work/keys/authorized_keys" "$work/config/ssh/host_ed25519"
    echo "журналы: $work"
    exit $rc
}
trap cleanup EXIT
set -E
trap 'echo "aws-https: ошибка в строке $LINENO: $BASH_COMMAND" >&2' ERR

read -r alloc ip < <(aws eip)
name=${ip//./-}.sslip.io
echo "адрес $ip, имя $name"

# --- Образ. ---
mkdir -p "$work/config/ssh" "$work/config/storage" "$work/keys"
printf '*\nebs sdf\n1\nformat\n' >"$work/config/storage/nvme-data"
for key in host_ed25519 client; do
    ssh-keygen -q -t ed25519 -N '' -C "wsos-aws-https-$key" -f "$work/keys/$key"
done
cp "$work/keys/client.pub" "$work/keys/authorized_keys"
python3 -I tools/ssh-keys.py host-seed "$work/keys/host_ed25519" >"$work/config/ssh/host_ed25519"
tls_bin=$(tools/tls-rs.sh)
rootfs=$(TLS_BIN=$tls_bin ROOTFS=$work/rootfs tools/bun-rootfs.sh)
cat >"$work/manifest.toml" <<EOF
volume = true
acme_directory = "https://acme-staging-v02.api.letsencrypt.org/directory"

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

[program.acme]
command = ["/bin/wsos-acme"]
profile = "wsos"
port = 3900
acme = true
outbound = ["dns", "acme-staging-v02.api.letsencrypt.org:443"]

[server.site]
server_name = ["$name"]
ssl_certificate = "acme"
ssl_redirect = true
proxy_pass = "app"

# Тот же load.js по HTTP без TLS: замер входной точки и Bun без терминатора.
[server.plain]
server_name = ["plain.test"]
ssl_certificate = "off"
proxy_pass = "app"
EOF
# Адреса VPC доверенные: ab с одного адреса не упирается в лимиты на адрес.
WSOS_SSH_DIR=$work/keys WSOS_TEST_ROUTES=1 WSOS_TRUST_GATEWAY=0 WSOS_TRUST_NET=${TRUST_NET:-172.31.0.0/16} \
    PROFILE=release FIRMWARE=uefi OUT="$work/wsos.img" ROOTFS="$rootfs" MANIFEST="$work/manifest.toml" \
    SECRETS="$work/config" tools/build.sh >/dev/null
# ELF ядра образа — для имён в профиле (общий каталог сборки может
# пересобрать другая работа, пока идёт стенд).
(source tools/env.sh && cp "$WSOS_TARGET_DIR/x86_64-unknown-none/release/wsos-kernel" "$work/wsos-kernel.elf")
ami=$(aws upload "$work/wsos.img" "wsos-https-$(date -u +%Y%m%d-%H%M%S)")
truncate -s 1G "$work/data.img"
snap=$(aws snapshot "$work/data.img" "wsos-https-data")
gid=$(aws group 22 +80 +443)

# --- Сервер и сертификат. ---
read -r sid _ spriv _ < <(aws launch-disk "$ami" "$type" "$gid" "$snap")
aws associate "$sid" "$alloc"
echo "сервер $sid ($type) $ip / $spriv"
com1() { aws console "$sid" >>"$work/server.com1" 2>/dev/null || true; }
issuer=
for _ in $(seq 90); do
    com1
    issuer=$(timeout 10 openssl s_client -connect "$ip:443" -servername "$name" </dev/null 2>/dev/null |
        openssl x509 -noout -issuer -ext subjectAltName 2>/dev/null | tr '\n' ' ' || true)
    [[ $issuer == *STAGING* ]] && break
    sleep 10
done
grep -E "acme|tls|volume:|boot: WARNING|nvme:" "$work/server.com1" | grep -v "metrics:" | sort -u | tail -20 || true
[[ $issuer == *STAGING* && $issuer == *"DNS:$name"* ]] || { echo "нет сертификата staging для $name: $issuer" >&2; exit 1; }
echo "сертификат: $issuer" | tee "$out"
code=$(curl -s -o /dev/null -w "%{http_code} %{redirect_url}" "http://$name/")
echo "HTTP: $code" | tee -a "$out"
[[ $code == 30[18]" https://$name/"* ]] || { echo "нет редиректа на HTTPS" >&2; exit 1; }
curl -s --fail -k --max-time 10 "https://$name/" >/dev/null
echo "HTTPS снаружи отвечает" | tee -a "$out"

# --- Замер изнутри VPC. ---
key=$HOME/.ssh/wsos_aws
[[ -f $key ]] || ssh-keygen -q -t ed25519 -N "" -C wsos-aws-bench -f "$key"
keyname=$(aws key "$key.pub")
ssh_opts=(-i "$key" -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$work/known"
          -o LogLevel=ERROR -o ConnectTimeout=10 -o ServerAliveInterval=15)
on() { local host=$1; shift; ssh "${ssh_opts[@]}" "ec2-user@$host" "$@"; }
wait_ssh() {
    for _ in $(seq 60); do on "$1" true 2>/dev/null && return 0; sleep 5; done
    echo "нет SSH на $1" >&2; return 1
}
read -r cid cpub _ < <(aws launch linux "$client" "$gid" "$keyname")
echo "клиент $cid ($client) $cpub"
targets=("wsos $spriv $name /cached?ttl=600&size=4194304")
if [[ $nginx == 1 ]]; then
    read -r nid npub npriv < <(aws launch linux "$type" "$gid" "$keyname")
    echo "nginx $nid ($type) $npub / $npriv"
    wait_ssh "$npub"
    # Тот же ответ, что у load.js на /, и файл 4 МиБ; сертификат — самоподписанный P-256.
    on "$npub" "sudo dnf install -q -y nginx >/dev/null && sudo mkdir -p /srv/wsos /etc/nginx/tls &&
        curl -s -k --resolve $name:443:$spriv https://$name/ | sudo tee /srv/wsos/index.html >/dev/null &&
        sudo head -c 4194304 /dev/urandom | sudo tee /srv/wsos/big >/dev/null &&
        sudo openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=nginx.test \
            -keyout /etc/nginx/tls/key.pem -out /etc/nginx/tls/cert.pem 2>/dev/null &&
        sudo tee /etc/nginx/conf.d/wsos.conf >/dev/null <<EOF
server {
    listen 443 ssl;
    http2 on;
    server_name nginx.test;
    ssl_certificate /etc/nginx/tls/cert.pem;
    ssl_certificate_key /etc/nginx/tls/key.pem;
    root /srv/wsos;
}
EOF
        sudo systemctl start nginx"
    targets+=("nginx $npriv nginx.test /big")
fi
wait_ssh "$cpub"
on "$cpub" "sudo dnf install -q -y httpd-tools >/dev/null && cat >/tmp/https-probe.py" <tools/https-probe.py
on "$cpub" "cat >/tmp/load-profile.py" <tools/load-profile.py
# Эхо-ответ размером в кадр 9001 (icmp.rs: буферы по MTU интерфейса).
on "$cpub" "ping -c 3 -i 0.5 -M do -s 8972 $spriv" | tee "$work/ping.txt" | tail -2
grep -q " 0% packet loss" "$work/ping.txt" || { echo "нет ответа на ping 9000 байт" >&2; exit 1; }
echo "ping 9000 байт внутри VPC отвечает" >>"$out"
for t in "${targets[@]}"; do
    read -r kind addr host big <<<"$t"
    on "$cpub" "bash -s" <<EOF | tee -a "$out"
set -u
echo "$addr $host" | sudo tee -a /etc/hosts >/dev/null
echo "== $kind https://$host (\$(date -u +%FT%TZ))"
curl -s -k -o /dev/null "https://$host$big"
echo "  4 МиБ по одному соединению (байт/с):" \$(for i in 1 2 3 4 5; do curl -s -k -o /dev/null -w "%{speed_download} " "https://$host$big"; done)
echo "  рукопожатие TLS, с:" \$(for i in 1 2 3; do curl -s -k -o /dev/null -w "%{time_appconnect} " "https://$host/"; done)
for opts in "-c 1" "-c 16" "-k -c 1" "-k -c 16"; do
    ab -q -r -n 5000 \$opts "https://$host/" >/tmp/ab.txt 2>&1
    echo "  ab \$opts:" \$(grep -E "Requests per second|Failed requests" /tmp/ab.txt | awk -F: '{ gsub(/ +/, " ", \$2); printf "%s;", \$2 }')
done
echo "  фазы, мс:" \$(python3 /tmp/https-probe.py $addr 443 $host 100)
EOF
done
# По звеньям: только ядро (308 с порта 80), ядро и Bun без TLS; разница с
# HTTPS выше — терминатор.
on "$cpub" "bash -s" <<EOF | tee -a "$out"
set -u
echo "$spriv plain.test" | sudo tee -a /etc/hosts >/dev/null
echo "== wsos по звеньям"
for url in "http://$name/" "http://plain.test/"; do
    for opts in "-c 1" "-c 16" "-k -c 1" "-k -c 16"; do
        ab -q -r -n 3000 \$opts "\$url" >/tmp/ab.txt 2>&1
        echo "  ab \$opts \$url:" \$(grep -E "Requests per second" /tmp/ab.txt | awk -F: '{ gsub(/ +/, " ", \$2); printf "%s;", \$2 }')
    done
done
echo "  фазы HTTP plain.test, мс:" \$(python3 /tmp/https-probe.py --plain $spriv 80 plain.test 100)
echo "  4 МиБ по HTTP без TLS (байт/с):" \$(for i in 1 2 3; do curl -s -o /dev/null -w "%{speed_download} " "http://plain.test/cached?ttl=600&size=4194304"; done)
echo "== профиль под нагрузкой (AP_MIN_RUN_US ${WSOS_AP_MIN_RUN_US:-200})"
m=http://$spriv:8080/metrics
echo "  https -k -c 16:" \$(python3 /tmp/load-profile.py \$m ab -q -r -k -c 16 -t 10 -n 10000000 "https://$name/")
echo "  https -c 16:   " \$(python3 /tmp/load-profile.py \$m ab -q -r -c 16 -t 10 -n 10000000 "https://$name/")
echo "  plain -k -c 16:" \$(python3 /tmp/load-profile.py \$m ab -q -r -k -c 16 -t 10 -n 10000000 "http://plain.test/")
echo "  https 4 МиБ x20:" \$(python3 /tmp/load-profile.py \$m sh -c 'for i in \$(seq 20); do curl -s -k -o /dev/null "https://$name/cached?ttl=600&size=4194304"; done')
EOF
# Профиль CPU 0 по сценариям (PROFILE_CPU0=1): консоль SSH сервера с ключом
# стенда, tools/profile.py. Сборщик выборок забирает одно из других ядер:
# на 2 vCPU программы на время профиля идут на CPU 0 (отметки «в
# программе»), но разбивка времени ядра по функциям остаётся верной.
if [[ ${PROFILE_CPU0:-0} == 1 ]]; then
    wsos() { ssh -i "$work/keys/client" -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new \
        -o UserKnownHostsFile="$work/known_hosts" -o LogLevel=ERROR -o ConnectTimeout=10 "wsos@$ip" "$@"; }
    elf=$work/wsos-kernel.elf
    declare -A load=(
        [https-k16]="ab -q -r -k -c 16 -t 30 -n 10000000 https://$name/"
        [https-c16]="ab -q -r -c 16 -t 30 -n 10000000 https://$name/"
        [plain-k16]="ab -q -r -k -c 16 -t 30 -n 10000000 http://plain.test/"
        [https-4m]="while :; do curl -s -k -o /dev/null 'https://$name/cached?ttl=600&size=4194304'; done"
    )
    for s in https-k16 https-c16 plain-k16 https-4m; do
        wsos syscalls >"$work/syscalls-$s.before" 2>&1 || true
        on "$cpub" "timeout 16 bash -c \"${load[$s]}\" >/dev/null 2>&1" &
        sleep 3
        wsos profile 8 >"$work/profile-$s.raw" || echo "профиль $s не снят" >&2
        wait || true
        wsos syscalls >"$work/syscalls-$s.after" 2>&1 || true
        python3 -I tools/profile.py "$work/profile-$s.raw" "$elf" >"$work/profile-$s.txt" 2>&1 || true
        echo "== профиль CPU 0: $s" | tee -a "$out"; head -70 "$work/profile-$s.txt" | tee -a "$out"
    done
fi
com1
grep -o "metrics: .*" "$work/server.com1" | tail -1 | tr ' ' '\n' |
    grep -E "^(tls_cert_not_after|conn_rejected_ip|gw_rejected|gw_responses_5xx|user_restarts|cpu_idle_pct)=" | tr '\n' ' ' | tee -a "$out" || true
echo
echo "ok   HTTPS на EC2: сертификат ACME (staging) для $name, редирект, замер — $out"
