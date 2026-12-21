#!/usr/bin/env bash
# Отдача файлов из /files против Ubuntu + nginx (sendfile) на одинаковых
# серверах Hetzner Cloud: одно приложение (userland/js/filestore.js) отвечает
# X-Accel-Redirect, тело шлёт входная точка WS-OS или nginx. Файлы — на Hetzner
# Volume (сетевой диск), у Linux — ext4.
#
#   tools/hetzner-files.sh all    up, run и down (down — и при ошибке)
#   tools/hetzner-files.sh up     серверы WS-OS, Linux и генератор, диски
#   tools/hetzner-files.sh run    загрузка файлов и замеры, таблица
#   tools/hetzner-files.sh down   удалить всё, что создал сценарий
#
# Замеры: файлы 1, 10 и 50 МиБ, которые помещаются в кэш (wrk, D секунд);
# набор COLD файлов по 50 МиБ, каждый один раз, после сброса кэша Linux и
# перезагрузки WS-OS; 1 МиБ рядом с 40 медленными клиентами (500 КиБ/с).
#
# Ресурсы помечены wsos=files; сценарий трогает только их. Платно: два CCX13,
# генератор и три диска по 10 ГБ — около 0,15 € в час. Переменные — как у
# tools/hetzner-recovery.sh, и GEN_TYPES, D (20), COLD (80).
set -euo pipefail
cd "$(dirname "$0")/.."
export PROFILE=${PROFILE:-release}
stand=files app_js=filestore.js app_manifest=tools/bench/files.toml app_probe=/ disks=2
TYPES=${TYPES:-"ccx13 ccx23"}
source tools/hetzner-stand.sh
GEN_TYPES=${GEN_TYPES:-"cx43 cpx42 cx33"}
D=${D:-20}
COLD=${COLD:-80}
out=out/bench/files-$(date +%Y%m%d-%H%M)

host_ip() { hapi GET "/servers?label_selector=$label&name=$1" | field "d['servers'][0]['public_net']['ipv4']['ip']"; }
on() {
    local h=$1
    shift
    ssh -F /dev/null -i "$SSH_KEY" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=10 "root@$h" "$@"
}
ubuntu() { # ubuntu ИМЯ ТИП... — сервер Ubuntu с нашим ключом
    local name=$1 fp key t reply
    shift
    fp=$(ssh-keygen -E md5 -lf "$SSH_KEY" | cut -d' ' -f2 | sed 's/^MD5://')
    key=$(hapi GET /ssh_keys | python3 -I -c "import json,sys; print(next(k['id'] for k in json.load(sys.stdin)['ssh_keys'] if k['fingerprint'] == sys.argv[1]))" "$fp")
    for t in "$@"; do
        if reply=$(hapi POST /servers "{\"name\":\"$name\",\"server_type\":\"$t\",\"location\":\"$LOCATION\",\"image\":\"ubuntu-24.04\",\"ssh_keys\":[$key],\"labels\":{\"wsos\":\"$stand\"}}" 2>&1); then
            say "$name ($t)"
            return 0
        fi
        echo "$name: $t — $(sed -n 's/.*"message": *"\([^"]*\)".*/\1/p' <<<"$reply" | head -1)" >&2
    done
    die "$name не создан"
}
ready() {
    for _ in $(seq 60); do
        on "$1" true 2>/dev/null && return 0
        sleep 3
    done
    die "$1: нет SSH"
}

stand_up() {
    up
    local type server linux gen bun
    type=$(hapi GET "/servers?label_selector=$label" | field "d['servers'][0]['server_type']['name']")
    ubuntu wsos-files-linux "$type"
    ubuntu wsos-files-gen $GEN_TYPES
    server=$(hapi GET "/servers?label_selector=$label&name=wsos-files-linux" | field "d['servers'][0]['id']")
    for _ in $(seq 60); do
        hapi POST /volumes "{\"name\":\"wsos-files-linux-$(date +%s)\",\"size\":10,\"server\":$server,\"automount\":false,\"labels\":{\"wsos\":\"files\"}}" >/dev/null 2>&1 && break
        sleep 2
    done
    linux=$(host_ip wsos-files-linux) gen=$(host_ip wsos-files-gen)
    ready "$linux"
    ready "$gen"
    on "$gen" "DEBIAN_FRONTEND=noninteractive apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y wrk >/dev/null"
    on "$linux" "DEBIAN_FRONTEND=noninteractive apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y nginx unzip >/dev/null"
    on "$linux" "cat >/root/filestore.js" <userland/js/filestore.js
    # Та же сборка под glibc и та же сумма, что в image.lock.
    read -r _ bun bun_sum < <(grep '^bun-glibc ' image.lock)
    on "$linux" bash -s "$bun" "$bun_sum" <<'EOF'
set -e
cd /root
curl -fsSL -o bun.zip "https://github.com/oven-sh/bun/releases/download/bun-v$1/bun-linux-x64.zip"
echo "$2  bun.zip" | sha256sum -c --quiet
unzip -q -j -o bun.zip bun-linux-x64/bun -d /usr/local/bin
disk=$(ls /dev/disk/by-id/scsi-0HC_Volume_* | head -1)
mkfs.ext4 -q "$disk"
mkdir -p /files && mount "$disk" /files && chmod 755 /files
cat >/etc/nginx/nginx.conf <<'CONF'
user root;
worker_processes auto;
worker_rlimit_nofile 65536;
events { worker_connections 8192; }
http {
    access_log off;
    sendfile on;
    tcp_nopush on;
    keepalive_requests 1000000;
    client_max_body_size 1g;
    upstream app { server 127.0.0.1:3001; keepalive 64; }
    server {
        listen 3000 backlog=4096;
        location /files/ { internal; root /; }
        location / {
            proxy_pass http://app;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_request_buffering off;
        }
    }
}
CONF
PORT=3001 systemd-run -q --unit=app --setenv=PORT=3001 /usr/local/bin/bun /root/filestore.js
nginx -t -q && systemctl restart nginx
sleep 2
curl -sf localhost:3000/
echo "linux: ядро $(uname -r), nginx $(nginx -v 2>&1 | cut -d/ -f2), $(nproc) ядер"
EOF
}

# Загрузка: файлы делает генератор, одинаковые для обеих машин.
load() {
    on "$gen" bash -s "$1" "$COLD" <<'EOF'
set -e
url=http://$1:3000
cd /root
[ -f blob ] || head -c 52428800 /dev/urandom >blob
put() { head -c "$2" blob | curl -sfS -T - "$url/up/$1?way=stream" >/dev/null; }
for i in $(seq 0 31); do put "m1-$i" 1048576; done
for i in $(seq 0 15); do put "m10-$i" 10485760; done
put m50-0 52428800
s=$(date +%s%N)
for i in $(seq 1 "$2"); do put "cold-$i" 52428800; done
echo "$(($2 * 50000 / (($(date +%s%N) - s) / 1000000)))"
EOF
}

hot() { # hot АДРЕС РАЗМЕР ФАЙЛОВ СОЕДИНЕНИЙ — МиБ/с, p99 мс, ошибки
    on "$gen" bash -s "$@" "$D" <<'EOF'
cat >/root/hot.lua <<'L'
local n = 0
request = function() n = n + 1; return wrk.format("GET", string.format("/send/%s-%d", SIZE, n % COUNT)) end
done = function(s, l) io.write(string.format("R %.0f %.1f %d\n", s.bytes / 1048576 / (s.duration / 1e6), l:percentile(99) / 1000,
    s.errors.connect + s.errors.read + s.errors.write + s.errors.status + s.errors.timeout)) end
L
{ echo "SIZE='$2' COUNT=$3"; cat /root/hot.lua; } >/root/run.lua
t=$(nproc); [ "$t" -gt "$4" ] && t=$4
wrk -t"$t" -c"$4" -d3s --timeout 30s -s /root/run.lua "http://$1:3000" >/dev/null
wrk -t"$t" -c"$4" -d"$5s" --timeout 30s -s /root/run.lua "http://$1:3000" | sed -n 's/^R //p'
EOF
}
cold() { # cold АДРЕС — МиБ/с, каждый файл один раз, 8 сразу
    on "$gen" bash -s "$1" "$COLD" <<'EOF'
s=$(date +%s%N)
seq 1 "$2" | xargs -P 8 -I{} curl -sfS -o /dev/null -w '%{size_download}\n' "http://$1:3000/send/cold-{}" >/root/cold.txt
awk -v ms=$((($(date +%s%N) - s) / 1000000)) '{ b += $1 } END { printf "%.0f %d\n", b / 1048576 / (ms / 1000), NR }' /root/cold.txt
EOF
}
slow() { # slow АДРЕС — 40 медленных клиентов рядом; итог — как у hot
    on "$gen" "for i in \$(seq 40); do timeout $((D + 10)) curl -s --limit-rate 500k -o /dev/null http://$1:3000/send/cold-\$((i % 8 + 1)) & done; sleep 2; pgrep -c curl >/root/slow.before" &
    local pid=$!
    sleep 3
    hot "$1" m1 32 8
    wait "$pid" || true
}
idle() { # занятость процессора за 5 с посреди замера, %
    if [[ $1 == "$ip" ]]; then
        metric cpu_idle_pct | awk '{ print 100 - $1 }'
    else
        on "$1" 'a=$(head -1 /proc/stat); sleep 5; b=$(head -1 /proc/stat); echo "$a" "$b"' |
            awk '{ for (i = 2; i <= 11; i++) t1 += $i; i1 = $5 + $6; for (i = 13; i <= 22; i++) t2 += $i; i2 = $16 + $17; printf "%.0f\n", 100 - 100 * (i2 - i1) / (t2 - t1) }'
    fi
}

run() {
    ip=$(host_ip wsos-files) linux=$(host_ip wsos-files-linux) gen=$(host_ip wsos-files-gen)
    mkdir -p "$out"
    local t name r cpu row
    declare -A res
    for t in wsos linux; do
        [[ $t == wsos ]] && r=$ip || r=$linux
        res[$t.upload]=$(load "$r")
        say "$t: загрузка ${res[$t.upload]} МиБ/с"
    done
    console metrics >"$out/wsos.loaded"
    for row in "1 МиБ, 48 соединений:m1 32 48" "10 МиБ, 16 соединений:m10 16 16" "50 МиБ, 4 соединения:m50 1 4"; do
        for t in wsos linux; do
            [[ $t == wsos ]] && r=$ip || r=$linux
            (sleep $((D / 2 + 3)) && idle "$r" >"$out/cpu") &
            res[$t.$row]=$(hot "$r" ${row#*:})
            wait $!
            cpu=$(cat "$out/cpu")
            res[$t.$row]+=" $cpu"
            say "$t ${row%%:*}: ${res[$t.$row]} (МиБ/с, p99 мс, ошибок, ЦП %)"
        done
    done
    for t in wsos linux; do
        [[ $t == wsos ]] && r=$ip || r=$linux
        res[$t.slow]=$(slow "$r")
        say "$t рядом с медленными: ${res[$t.slow]}"
    done
    console metrics >"$out/wsos.hot"
    console reboot >/dev/null 2>&1 || true
    sleep 5
    alive
    on "$linux" 'sync; echo 3 >/proc/sys/vm/drop_caches'
    for t in wsos linux; do
        [[ $t == wsos ]] && r=$ip || r=$linux
        res[$t.cold]=$(cold "$r")
        say "$t с диска: ${res[$t.cold]} (МиБ/с, файлов)"
    done
    console metrics >"$out/wsos.cold"
    {
        echo "WS-OS $(git rev-parse --short HEAD), $(hapi GET "/servers?label_selector=$label&name=wsos-files" | field "d['servers'][0]['server_type']['name']"), $LOCATION, wrk $D с"
        echo
        echo "| Замер | WS-OS | nginx |"
        echo "| --- | --- | --- |"
        echo "| Загрузка по одному, 50 МиБ, МиБ/с | ${res[wsos.upload]} | ${res[linux.upload]} |"
        for row in "1 МиБ, 48 соединений:m1 32 48" "10 МиБ, 16 соединений:m10 16 16" "50 МиБ, 4 соединения:m50 1 4"; do
            echo "| ${row%%:*}: МиБ/с, p99 мс, ошибок, ЦП % | ${res[wsos.$row]} | ${res[linux.$row]} |"
        done
        echo "| 1 МиБ, 8 соединений рядом с 40 медленными: МиБ/с, p99 мс, ошибок | ${res[wsos.slow]} | ${res[linux.slow]} |"
        echo "| $COLD × 50 МиБ с диска, 8 сразу: МиБ/с, файлов | ${res[wsos.cold]} | ${res[linux.cold]} |"
    } | tee "$out/table.md"
}

case ${1:-} in
up) stand_up ;;
run | down) "$1" ;;
all)
    trap down EXIT
    stand_up
    run
    ;;
*) sed -n '2,22p' "$0"; exit 2 ;;
esac
