#!/usr/bin/env bash
# Стенд ENA на EC2: WS-OS загружается на машине Nitro, сеть — через ENA.
#
#   tools/aws-ena.sh image             собрать UEFI-образ с сайтом в ramdisk и зарегистрировать AMI
#                                      (out/aws/ami); диск машины — NVMe, сайт читается из ramdisk
#   tools/aws-ena.sh run [ТИП]         запустить машину (по умолчанию t3.micro), записывать COM1 в
#                                      out/aws/ID.log и ждать ответа /healthz; машина остаётся
#   tools/aws-ena.sh check             /healthz и счётчики /metrics последней машины
#   tools/aws-ena.sh console           вывод COM1 последней машины
#   tools/aws-ena.sh down              удалить машины, AMI, снимки и группы с тегом wsos-test
#
# Машина, AMI и снимок стоят денег, пока существуют: после серии — down. Порт HTTP открыт
# только для адреса этой машины. Сборка тестовая (WSOS_TEST_ROUTES=1, /metrics снаружи) и без
# ключей SSH и секретов: образ ничего секретного не содержит. Ключи AWS — AWS_KEY и AWS_SECRET
# в .env, регион — AWS_REGION (по умолчанию eu-north-1). Запускать из WSL или Linux.
set -euo pipefail
cd "$(dirname "$0")/.."

mkdir -p out/aws
port=$(awk '/HTTP_PORT:/ { gsub(";", ""); print $NF }' kernel/src/config.rs)
aws() { python3 -I tools/aws.py "$@"; }
last() { [[ -f out/aws/instance ]] || { echo "нет машины: tools/aws-ena.sh run" >&2; exit 1; }; read -r id ip <out/aws/instance; }

case ${1:-} in
image)
    img=out/aws/wsos-ena.img
    empty=$(mktemp -d)
    trap 'rm -rf "$empty"' EXIT
    tools/content.sh >/dev/null
    # WSOS_AWS_SSH=1: консоль SSH (профиль, счётчики) с одноразовыми ключами
    # этого стенда — ключ входа out/aws/ssh_key удаляется по down вместе с
    # AMI, в которой лежит ключ хоста.
    if [[ ${WSOS_AWS_SSH:-0} == 1 ]]; then
        rm -f out/aws/ssh_key out/aws/ssh_key.pub
        ssh-keygen -q -t ed25519 -N '' -C wsos-aws-test -f out/aws/ssh_key
        ssh-keygen -q -t ed25519 -N '' -C wsos-aws-host -f "$empty/host_ed25519"
        cp out/aws/ssh_key.pub "$empty/authorized_keys"
    fi
    WSOS_SSH_DIR=$empty WSOS_TEST_ROUTES=1 WSOS_TRUST_GATEWAY=0 \
        PROFILE=release FIRMWARE=uefi OUT=$img RAMDISK=out/content.img tools/build.sh >/dev/null
    name=wsos-ena-$(date -u +%Y%m%d-%H%M%S)
    echo "образ $img ($(du -h "$img" | cut -f1)) → AMI $name"
    aws upload "$img" "$name" | tee out/aws/ami
    ;;
run)
    type=${2:-t3.micro}
    [[ -f out/aws/ami ]] || { echo "нет AMI: tools/aws-ena.sh image" >&2; exit 1; }
    aws run "$(cat out/aws/ami)" "$type" "$port" | tee out/aws/instance
    last
    log=out/aws/$id.log
    echo "машина $id ($type) $ip; COM1 → $log"
    for _ in $(seq 90); do
        aws console "$id" >"$log" 2>/dev/null || true
        if curl --silent --fail --max-time 3 "http://$ip:$port/healthz" >/dev/null; then
            echo "/healthz отвечает"
            # COM1 приходит с задержкой: строк сети в журнале может ещё не быть.
            aws console "$id" >"$log" 2>/dev/null || true
            grep -E "net: " "$log" | tail -20 || true
            exit 0
        fi
        sleep 10
    done
    echo "нет ответа /healthz за 15 минут; последний вывод COM1:" >&2
    tail -40 "$log" >&2
    exit 1
    ;;
check)
    last
    curl --silent --fail --max-time 5 "http://$ip:$port/healthz"; echo
    curl --silent --fail --max-time 5 "http://$ip:$port/metrics" | grep -E "^(net_|ena_|conn_|req_)" || true
    ;;
console)
    last
    aws console "$id"
    ;;
down)
    aws down
    rm -f out/aws/instance out/aws/ami out/aws/ssh_key out/aws/ssh_key.pub
    ;;
*)
    sed -n '1d;/^#/!q;p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac
