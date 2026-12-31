#!/usr/bin/env bash
# Сколько стоит `fsync` на томе /data при разном числе файлов: один сервер
# Hetzner Cloud и один Hetzner Volume, сборки — по очереди.
#
#   tools/hetzner-fsync.sh all ДЕРЕВО...  up, run и down (down — и при ошибке)
#   tools/hetzner-fsync.sh up             сервер, пустой диск 10 ГБ, образ
#   tools/hetzner-fsync.sh run ДЕРЕВО...  для каждого каталога с исходниками (полный путь):
#                  диск обнулён, образ собран и записан, замеры
#   tools/hetzner-fsync.sh down           удалить всё, что создал сценарий
#
# Порядок имеет значение: сетевой диск меняет скорость за день. Надёжнее
# чередовать: A B A B. Ресурсы помечены wsos=fsync; сценарий трогает только их.
# Платно: около 0,02 € за прогон. Переменные — как у tools/hetzner-recovery.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
export PROFILE=${PROFILE:-release}
stand=fsync app_js=volume.js app_manifest=manifests/volume.toml app_probe=/volume
source tools/hetzner-stand.sh
# Ключ rescue-системы закрепляет tools/hetzner.sh rescue.
rescue_known=${XDG_CACHE_HOME:-$HOME/.cache}/wsos/rescue_known_hosts
rescue_ssh() {
    ssh -F /dev/null -o ServerAliveInterval=15 -o StrictHostKeyChecking=yes -o HostKeyAlgorithms=ssh-ed25519 -o UserKnownHostsFile="$rescue_known" -o LogLevel=ERROR \
        -o IdentitiesOnly=yes -i "$SSH_KEY" "root@$ip" "$@"
}
measure() { # measure ПОДПИСЬ
    say "$1: страница и fsync — $(app '/fsync?n=200' 120) мс; транзакция SQLite — $(app '/bench?n=100' 120) мс"
}
run() {
    local tree server
    ip=$(address) || die "нет стенда: сначала up"
    server=$(ids servers)
    for tree in "$@"; do
        tools/hetzner.sh rescue "$ip" | sed 's/^/    /'
        # Места суперблоков обоих форматов: том размечается заново.
        rescue_ssh 'dd if=/dev/zero of="$(readlink -f /dev/disk/by-id/scsi-0HC_Volume_*)" bs=1M count=80 conv=fsync status=none'
        # Свой каталог сборки: в общем cargo принял бы библиотеки соседа за свежие.
        (cd "$tree" && echo "$ip" | WSOS_TARGET_DIR=$tree/out/target RESCUE_TOFU=1 BUN=1 APP=$app_js MANIFEST=$app_manifest tools/hetzner.sh deploy "$ip" server bios) | tail -2 | sed 's/^/    /'
        sleep 5
        alive
        say "== $tree"
        app /init >/dev/null || die "/init"
        measure "файлов 10"
        app "/many?from=0&to=3000" 120 >/dev/null || die "/many"
        measure "файлов 3000"
        # Предел созданных узлов поднимается на загруженные с тома.
        hapi POST "/servers/$server/actions/reset" >/dev/null
        sleep 10
        alive
        app "/many?from=3000&to=6000" 120 >/dev/null || die "/many"
        measure "файлов 6000"
        say "фиксация до $(($(metric vol_commit_us_max) / 1000)) мс, ошибок диска $(metric vol_errors)"
    done
}

cmd=${1:-}
[[ -z $cmd ]] || shift
case $cmd in
up | down) "$cmd" ;;
run) run "$@" ;;
all)
    trap down EXIT
    up
    run "$@"
    ;;
*) sed -n '1d;/^#/!q;p' "$0"; exit 2 ;;
esac
