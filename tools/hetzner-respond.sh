#!/usr/bin/env bash
# Отзывчивость соседа и консоли рядом с программами, которые нагружают машину
# в рамках своих пределов: вычисления, системные вызовы, трафик, чтение мимо
# кэша и запись. Один сервер Hetzner Cloud: сначала Ubuntu (systemd, у каждой
# программы своя cgroup, nginx), потом на нём же WS-OS — железо одно.
#
#   tools/hetzner-respond.sh all    up, run и down (down — и при ошибке)
#   tools/hetzner-respond.sh up     сервер, три пустых диска по 20 ГБ, генератор
#   tools/hetzner-respond.sh run    замеры: Linux, образ, WS-OS
#   tools/hetzner-respond.sh wsos   только WS-OS: записать образ и измерить
#                                   (wsos -1 — то же под именем wsos-1, с WSOS_MAX_CPUS=1)
#   tools/hetzner-respond.sh down   удалить всё, что создал сценарий
#
#   TYPES     тип сервера (ccx13 — 2 выделенных ядра, ccx23 — 4)
#   PROFILES="loop1 wsync"  после замера WS-OS — профиль всех ядер за 5 с посреди этих
#             случаев, в out/hetzner-respond/profile-СЛУЧАЙ.txt (разбор — tools/profile.py)
#   CPUS=2    повторить всё на стольких ядрах (WS-OS — с WSOS_MAX_CPUS=2)
#   ONE_CPU=1 потом повторить всё на одном ядре (WS-OS — с WSOS_MAX_CPUS=1)
#   SECONDS_EACH, CASES   секунд на случай (20) и случаи (все)
#   CASES_LESS   случаи для повтора на меньшем числе ядер, без чтения мимо кэша
#   SET_MIB   набор для чтения; должен быть больше памяти сервера (ccx23 — 18432 и
#             DISK_GB=50)
# Ресурсы помечены wsos=respond и wsos=respondgen. Платно: около 0,15 € в час. `down`
# обязателен. Остальное — как у tools/hetzner-recovery.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
export PROFILE=${PROFILE:-release}
TYPES=${TYPES:-ccx13}
stand=respond app_js=respond-site.js app_manifest=manifests/respond.toml app_probe=/ disks=3 disk_gb=${DISK_GB:-20} image=0
source tools/hetzner-stand.sh
source tools/env.sh
SECONDS_EACH=${SECONDS_EACH:-20} SET_MIB=${SET_MIB:-10240} CASES=${CASES:-}
# Предел /files и /db нарушителя — на набор и запись по кругу.
if ((SET_MIB > 12000)); then
    app_manifest=$work/respond.toml
    sed -E "s/^(db|files)_mib = .*/\1_mib = $((SET_MIB + 2000))/" manifests/respond.toml >"$app_manifest"
fi
BUN_GLIBC=${BUN_GLIBC:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun/bun-linux-x64/bun}
opts=(-F /dev/null -i "$SSH_KEY" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=accept-new
    -o UserKnownHostsFile="$work/known" -o LogLevel=ERROR -o ConnectTimeout=10 -o ServerAliveInterval=15)
on() { local h=$1; shift; ssh "${opts[@]}" "root@$h" "$@"; }
gen() { hapi GET "/servers?label_selector=wsos%3Drespondgen" | field "d['servers'][0]['public_net']['ipv4']['ip']"; }
wait_ssh() { for _ in $(seq 60); do on "$1" true 2>/dev/null && return; sleep 5; done; die "$1: нет SSH"; }

base_up=$(declare -f up) base_down=$(declare -f down)
eval "stand_${base_up}"
eval "stand_${base_down}"
up() {
    rm -f "$work/known"
    stand_up
    local key fp t id
    fp=$(ssh-keygen -E md5 -lf "$SSH_KEY" | cut -d' ' -f2 | sed 's/^MD5://')
    key=$(hapi GET /ssh_keys | python3 -I -c "import json,sys; print(next(k['id'] for k in json.load(sys.stdin)['ssh_keys'] if k['fingerprint'] == sys.argv[1]))" "$fp")
    for t in cpx32 cx33 cpx22 cx23; do
        id=$(hapi POST /servers "{\"name\":\"wsos-$stand-gen\",\"server_type\":\"$t\",\"location\":\"$LOCATION\",\"image\":\"ubuntu-24.04\",\"ssh_keys\":[$key],\"labels\":{\"wsos\":\"respondgen\"}}" 2>/dev/null | field "d['server']['id']" 2>/dev/null) && break
    done
    [[ -n ${id:-} ]] || die "генератор не создан"
    sleep 15
    wait_ssh "$(gen)"
    on "$(gen)" 'cloud-init status --wait >/dev/null; DEBIAN_FRONTEND=noninteractive apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y wrk >/dev/null'
    scp "${opts[@]}" -q "$work/ssh/client" "root@$(gen):/root/key"
    say "генератор $t"
}
down() {
    local id found rc=0
    found=$(hapi GET "/servers?label_selector=wsos%3Drespondgen" | field "' '.join(str(s['id']) for s in d['servers'])") ||
        { echo "ВНИМАНИЕ: список генераторов не получен — проверьте Hetzner Console" >&2; rc=1; }
    for id in $found; do
        hapi DELETE "/servers/$id" >/dev/null && echo "удалён генератор $id"
    done
    stand_down || rc=1
    return $rc
}

linux() {
    wait_ssh "$ip"
    [[ -x $BUN_GLIBC ]] || die "нет $BUN_GLIBC"
    on "$ip" 'cloud-init status --wait >/dev/null; mkdir -p /app; DEBIAN_FRONTEND=noninteractive apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y nginx >/dev/null; systemctl stop "app*" nginx || true'
    scp "${opts[@]}" -q "$BUN_GLIBC" "root@$ip:/usr/local/bin/bun"
    scp "${opts[@]}" -q userland/js/respond-site.js userland/js/respond-hog.js "root@$ip:/app/"
    on "$ip" "cat >>/root/.ssh/authorized_keys" <"$work/ssh/client.pub"
    on "$ip" bash -s <<'EOF'
set -euo pipefail
chmod 755 /usr/local/bin/bun
for m in /data /db /files; do while mountpoint -q $m; do umount $m; done; done
disks=(/dev/disk/by-id/scsi-0HC_Volume_*)
for i in 0 1 2; do
    d=${disks[i]} m=$(echo /data /db /files | cut -d' ' -f$((i + 1)))
    mkfs.ext4 -q -F "$d"; mkdir -p $m; mount -o noatime "$d" $m; chown www-data $m
done
{
    echo 'user www-data; worker_processes auto; worker_rlimit_nofile 65536; events { worker_connections 8192; }'
    echo 'http { access_log off; tcp_nodelay on; keepalive_requests 1000000; proxy_http_version 1.1; proxy_set_header Connection "";'
    for p in 0 1 2 3 4 5 6 7; do
        echo "upstream u$p { server 127.0.0.1:400$p; keepalive 128; } server { listen 300$p backlog=4096; location / { proxy_pass http://u$p; } }"
    done
    echo '}'
} >/etc/nginx/nginx.conf
for p in 0 1 2 3 4 5 6 7; do
    js=respond-hog.js; case $p in 0 | 7) js=respond-site.js ;; esac
    printf '[Service]\nExecStart=/usr/local/bin/bun /app/%s\nUser=www-data\nLimitNOFILE=65536\nEnvironment=PORT=400%s%s\nCPUAccounting=yes\nIOAccounting=yes\nRestart=always\n' \
        "$js" "$p" "$(case $p in 1) echo ' DISKS=1' ;; 7) echo ' BASE=1' ;; esac)" >/etc/systemd/system/app$p.service
done
systemctl daemon-reload
systemctl start app0 app1 app2 app3 app4 app5 app6 app7
systemctl restart nginx
echo "linux $(uname -r), ядер $(nproc)"
EOF
}
# Диски — снова пустые: том размечается заново.
clear_disks() {
    on "$ip" 'systemctl stop nginx app0 app1 app2 app3 app4 app5 app6 app7; umount /data /db /files; for d in /dev/disk/by-id/scsi-0HC_Volume_*; do wipefs -qa "$d"; dd if=/dev/zero of="$(readlink -f "$d")" bs=1M count=100 conv=fsync status=none; done'
}
measure() { # measure СИСТЕМА
    local g state
    if [[ $1 == *-[0-9]* && -n ${CASES_LESS:-} ]]; then local CASES=$CASES_LESS SET_MIB=512; fi
    g=$(gen)
    scp "${opts[@]}" -q tools/respond/probe.py "root@$g:/root/probe.py"
    on "$g" "for p in 0 1 2 3 4 5 6 7; do for i in \$(seq 60); do curl -sf -m 3 http://$ip:300\$p/ >/dev/null && break; sleep 1; done; done; curl -sf 'http://$ip:3001/prepare?mib=$SET_MIB'" >/dev/null || die "$1: программы не отвечают"
    for _ in $(seq 120); do
        sleep 10
        state=$(on "$g" "curl -s -m 20 http://$ip:3001/count") || continue
        [[ $state == *done ]] && break
        [[ $state != *failed* ]] || die "$1: наборы: $state"
    done
    [[ $state == *done ]] || die "$1: наборы не готовы: $state"
    say "$1: наборы готовы"
    on "$g" "python3 -I /root/probe.py $1 $ip $SECONDS_EACH /root/result.jsonl $CASES"
    scp "${opts[@]}" -q "root@$g:/root/result.jsonl" "$work/result.jsonl"
}
profiles() {
    local case g
    g=$(gen)
    cp "$WSOS_TARGET_DIR/x86_64-unknown-none/release/wsos-kernel" "$work/kernel.elf"
    for case in ${PROFILES:-}; do
        if [[ $case == net* ]]; then
            on "$g" "for p in \$(seq ${case#net}); do (wrk -t2 -c50 -d9s http://$ip:300\$p/blob >/dev/null 2>&1 &); done" </dev/null
        else
            on "$g" "curl -sf 'http://$ip:3001/do?what=${case%[0-9]}&s=9'" >/dev/null
        fi
        sleep 2
        console profile 5 all >"$work/profile-$case.txt" || true
        sleep 4
    done
}
wsos() { # wsos [СУФФИКС]
    local n=${1:-}
    ip=$(address) || die "нет стенда: сначала up"
    write_image
    measure "wsos$n"
    [[ -n $n ]] || profiles
    console metrics >"$work/metrics$n.txt"
    console ps >"$work/ps$n.txt"
    console log 200 >"$work/log$n.txt" || true
}
run() {
    ip=$(address) || die "нет стенда: сначала up"
    on "$(gen)" 'rm -f result.jsonl'
    linux
    measure linux
    local less=${CPUS:-}
    [[ ${ONE_CPU:-0} != 1 ]] || less=1
    if [[ -n $less ]]; then
        on "$ip" "for c in /sys/devices/system/cpu/cpu[1-9]*; do ((\${c##*cpu} < $less)) || echo 0 >\$c/online; done; systemctl restart app0 app1 app2 app3 app4 app5 app6 app7 nginx; nproc"
        measure "linux-$less"
    fi
    clear_disks
    wsos
    if [[ -n $less ]]; then WSOS_MAX_CPUS=$less wsos "-$less"; fi
    python3 -I tools/respond/verdict.py "$work/result.jsonl"
}

case ${1:-} in
up | run | down) "$1" ;;
wsos) "$@" ;;
all)
    trap down EXIT
    up
    run
    ;;
*) sed -n '1d;/^#/!q;p' "$0"; exit 2 ;;
esac
