#!/usr/bin/env bash
# Замер WS-OS против Linux на EC2 изнутри VPC: клиент — Amazon Linux
# в той же подсети, сервер — WS-OS (AMI из tools/aws-ena.sh image) или Amazon
# Linux с nginx на тех же файлах.
#
#   tools/aws-bench.sh wsos  [ТИП]   сервер WS-OS (по умолчанию m7i-flex.large)
#   tools/aws-bench.sh linux [ТИП]   сервер nginx на Amazon Linux 2023
#
# Клиент — CLIENT (по умолчанию c7i-flex.large). Сценарии, с клиента по частному адресу:
#   - одно скачивание BIG.BIN (8 МиБ), 5 раз;
#   - четыре скачивания одновременно, 3 раза;
#   - ab: 20000 запросов главной страницы, по одному и по 4 одновременно.
# Ядро WS-OS собирается с WSOS_TRUST_NET=TRUST_NET (по умолчанию 172.31.0.0/16 —
# VPC по умолчанию): лимиты на адрес к клиенту не применяются, иначе замер с
# одного адреса меряет защиту (ответы 429, сброс соединений сверх 4).
#
# Итог — out/aws/bench-ВИД-ТИП.txt. Все ресурсы (машины, AMI, снимок, группа,
# ключ) удаляются в конце, в том числе после ошибки. Ключ SSH для машин
# Amazon Linux — ~/.ssh/wsos_aws (создаётся, в репозиторий не попадает).
# Запускать из WSL или Linux; ключи AWS — как у tools/aws.py.
set -euo pipefail
cd "$(dirname "$0")/.."

kind=${1:-}
type=${2:-m7i-flex.large}
client=${CLIENT:-c7i-flex.large}
trust_net=${TRUST_NET:-172.31.0.0/16}
# PROFILE=1 (только wsos): после замера — профиль CPU 0 под нагрузкой
# (консоль SSH с одноразовым ключом стенда, tools/profile.py) в
# out/aws/profile-СЦЕНАРИЙ.txt.
profile=${PROFILE:-0}
[[ $kind == wsos ]] || profile=0
[[ $kind == wsos || $kind == linux ]] || { sed -n '1d;/^#/!q;p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
port=$(awk '/HTTP_PORT:/ { gsub(";", ""); print $NF }' kernel/src/config.rs)
aws() { python3 -I tools/aws.py "$@"; }
mkdir -p out/aws
out=out/aws/bench-$kind-$type.txt
known=$(mktemp)
site=$(mktemp -d)
sid=
cleanup() {
    rm -rf "$known" "$site"
    # Консоль сервера WS-OS — до удаления: при ошибке по ней видно, что было.
    if [[ $kind == wsos && -n $sid ]]; then
        aws console "$sid" >"out/aws/bench-$kind-$type-com1.log" 2>/dev/null || true
    fi
    LC_ALL=C.UTF-8 tools/aws-ena.sh down || true
}
trap cleanup EXIT
set -E
trap 'echo "aws-bench: ошибка в строке $LINENO: $BASH_COMMAND" >&2' ERR

key=$HOME/.ssh/wsos_aws
[[ -f $key ]] || ssh-keygen -q -t ed25519 -N "" -C wsos-aws-bench -f "$key"
ssh_opts=(-i "$key" -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$known"
          -o LogLevel=ERROR -o ConnectTimeout=10 -o ServerAliveInterval=15)
on() { local host=$1; shift; ssh "${ssh_opts[@]}" "ec2-user@$host" "$@"; }
wait_ssh() {
    for _ in $(seq 60); do on "$1" true 2>/dev/null && return 0; sleep 5; done
    echo "нет SSH на $1" >&2; return 1
}

if [[ $kind == wsos ]]; then
    # Сборка для замера: адреса VPC доверенные, лимиты на адрес к клиенту не
    # применяются (иначе ab с одного адреса меряет защиту: 429 и сбросы).
    WSOS_AWS_SSH=$profile WSOS_TRUST_NET=$trust_net LC_ALL=C.UTF-8 tools/aws-ena.sh image >/dev/null
fi
keyname=$(aws key "$key.pub")
gid=$(aws group 22 "$port")
read -r cid cpub cpriv < <(aws launch linux "$client" "$gid" "$keyname")
echo "клиент $cid ($client) $cpub / $cpriv"
if [[ $kind == wsos ]]; then
    read -r sid spub spriv < <(aws launch "$(cat out/aws/ami)" "$type" "$gid")
else
    read -r sid spub spriv < <(aws launch linux "$type" "$gid" "$keyname")
fi
[[ -n ${cid:-} && -n ${sid:-} ]] || { echo "машины не запущены" >&2; exit 1; }
echo "сервер $sid ($kind, $type) $spub / $spriv"

wait_ssh "$cpub"
on "$cpub" "sudo dnf install -q -y httpd-tools >/dev/null"
if [[ $kind == linux ]]; then
    # Те же файлы, что в ramdisk WS-OS: каталог site/ и BIG.BIN из out/content.img.
    [[ -f out/content.img ]] || tools/content.sh >/dev/null
    mcopy -s -n -i out/content.img@@1M '::*' "$site/"
    wait_ssh "$spub"
    on "$spub" "sudo dnf install -q -y nginx >/dev/null && sudo mkdir -p /srv/wsos && sudo chown ec2-user /srv/wsos"
    scp -q -r "${ssh_opts[@]}" "$site"/. "ec2-user@$spub:/srv/wsos/"
    # Каталог из mktemp — 700: nginx (пользователь nginx) его не прочтёт.
    on "$spub" "chmod -R a+rX /srv/wsos"
    on "$spub" "sudo tee /etc/nginx/conf.d/wsos.conf >/dev/null <<EOF
server {
    listen $port;
    root /srv/wsos;
    index INDEX.HTM;
    location = /healthz { return 200 \"ok\n\"; }
}
EOF
sudo systemctl start nginx"
fi
url=http://$spriv:$port
# Эталон — файл из образа контента, не ответ сервера.
want=$(mcopy -n -i out/content.img@@1M ::BIG.BIN - | sha256sum | cut -c1-16)
on "$cpub" "for i in \$(seq 90); do curl -s --max-time 3 -o /dev/null $url/healthz && exit 0; sleep 5; done; exit 1" ||
    { echo "сервер не ответил на /healthz" >&2; [[ $kind == wsos ]] && aws console "$sid" | tail -30 >&2; exit 1; }

on "$cpub" "bash -s" >"$out" <<EOF
set -u
echo "== $kind $type, клиент $client, \$(date -u +%FT%TZ)"
# MTU клиента (Amazon Linux в VPC — 9001) и MSS соединения с сервером: кадры
# какого размера на самом деле ходят (у WS-OS — WSOS_ENA_MTU, по умолчанию 9001).
echo "  MTU клиента:" \$(ip -o link show | awk '\$2 != "lo:" { for (i = 1; i < NF; i++) if (\$i == "mtu") print \$2, \$(i+1) }')
# rcvmss — наибольший сегмент, пришедший от сервера (медленная закачка, чтобы
# соединение было живо при чтении ss).
curl -s --limit-rate 2M -o /dev/null $url/BIG.BIN & sleep 1
echo "  TCP до сервера:" \$(ss -tin dst $spriv | grep -oE "(adv|rcv)?mss:[0-9]+" | sort -u | tr "\\n" " ")
kill %1 2>/dev/null; wait 2>/dev/null
want=$want
for path in / /BIG.BIN; do
    code=\$(curl -s -o /dev/null -w "%{http_code}" $url\$path)
    [ "\$code" = 200 ] || { echo "ОШИБКА: \$path отвечает \$code"; exit 1; }
done
echo "== одно соединение, BIG.BIN 8 МиБ (байт/с)"
for i in 1 2 3 4 5; do
    curl -s -o /tmp/big -w "%{speed_download}\n" $url/BIG.BIN
    [ "\$(sha256sum /tmp/big | cut -c1-16)" = "\$want" ] || echo "ИСКАЖЕНО"
done
counters() {
    # Счётчики сервера по HTTP (тестовая сборка WS-OS отдаёт /metrics всем);
    # карта обновляет свои раз в 5 с — перед чтением ждём.
    [ $kind = wsos ] || return 0
    sleep 6
    echo "  сервер \$1:" \$(curl -s $url/metrics | grep -E "^(ena_(bw|pps|conntrack|rx_drops|tx_drops|rx_overruns)[a-z_]*|tcp_(rto|fast|partial|loss)[a-z_]*|tx_ring_full|net_polls|conn_evicted|tx_full_waits) " | tr " " "=" | tr "\\n" " ")
}
counters "до"
echo "== четыре одновременно (с, всего 32 МиБ)"
nstat -n >/dev/null 2>&1 || true
for r in 1 2 3; do
    s=\$(date +%s.%N)
    for i in 1 2 3 4; do curl -s -o /tmp/big\$i -w "%{time_connect} %{time_starttransfer} %{time_total}\\n" $url/BIG.BIN >/tmp/t\$i & done; wait
    e=\$(date +%s.%N)
    echo "\$e \$s" | awk '{ printf "%.3f\n", \$1 - \$2 }'
    for i in 1 2 3 4; do [ "\$(sha256sum /tmp/big\$i | cut -c1-16)" = "\$want" ] || echo "ИСКАЖЕНО"; done
    echo "  соединение / первый байт / всё, с:" \$(cat /tmp/t1 /tmp/t2 /tmp/t3 /tmp/t4 | tr "\\n" ";")
done
counters "после"
echo "  клиент:" \$(nstat 2>/dev/null | grep -E "TcpRetransSegs|TcpExtTCPSynRetrans|TcpExtTCPTimeouts|TcpExtTCPLossProbes|TcpExtTCPOFOQueue|TcpExtTCPZeroWindowDrop|TcpExtTCPRcvQDrop" | awk "{ printf \"%s=%s \", \\\$1, \\\$2 }")
echo "== главная страница"
curl -s -i $url/ | head -c 400 | sed -n '1,12p'
echo
for opts in "-c 1" "-c 4" "-c 16" "-k -c 1" "-k -c 4" "-k -c 16"; do
    echo "== ab -r -n 20000 \$opts /"
    ab -q -r -n 20000 \$opts $url/ >/tmp/ab.txt 2>&1
    grep -E "Complete requests|Failed requests|   \(Connect|Non-2xx|Keep-Alive requests|Requests per second|Time per request.*\(mean\)|  50%|  99%| 100%|apr_" /tmp/ab.txt || tail -5 /tmp/ab.txt
done
true
EOF
cat "$out"
if [[ $profile == 1 ]]; then
    wsos() { ssh -i out/aws/ssh_key -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new \
        -o UserKnownHostsFile="$known" -o LogLevel=ERROR -o ConnectTimeout=10 "wsos@$spub" "$@"; }
    source tools/env.sh
    elf=$WSOS_TARGET_DIR/x86_64-unknown-none/release/wsos-kernel
    # Нагрузка с клиента идёт дольше профиля (8 с); профиль — с этой машины.
    declare -A load=(
        [download4]="while :; do for i in 1 2 3 4; do curl -s -o /dev/null $url/BIG.BIN & done; wait; done"
        [ab16]="ab -q -r -n 400000 -c 16 $url/ >/dev/null"
        [abk4]="ab -q -r -k -n 2000000 -c 4 $url/ >/dev/null"
    )
    for name in download4 ab16 abk4; do
        on "$cpub" "timeout 20 bash -c '${load[$name]}'" &
        sleep 3
        wsos profile 8 >"out/aws/profile-$name.raw" || echo "профиль $name не снят" >&2
        wait
        python3 -I tools/profile.py "out/aws/profile-$name.raw" "$elf" >"out/aws/profile-$name.txt" 2>&1 || true
        echo "== профиль $name"; head -40 "out/aws/profile-$name.txt"
    done
fi
if [[ $kind == wsos ]]; then
    aws console "$sid" >"out/aws/bench-$kind-$type-com1.log" || true
    grep -o "metrics: .*" "out/aws/bench-$kind-$type-com1.log" | tail -1 | tr ' ' '\n' |
        grep -E "^(conn_rejected_ip|tx_dropped|tx_ring_full|tcp_rto_retransmits|tcp_fast_retransmits|tcp_partial_ack_retransmits|ena_resets|cpu_idle_pct)=" |
        tr '\n' ' ' | tee -a "$out" || true # строки metrics в консоли может не быть (буфер EC2 — последние 64 КиБ)
    echo
fi
