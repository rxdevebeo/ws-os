#!/usr/bin/env bash
# Место в /files, обещанное соседям (store/src/room.rs), на настоящем диске:
# программа big с пределом больше диска заполняет /files, пока ядро не откажет,
# а соседка small после этого пишет и заводит файлы.
#
#   tools/hetzner-room.sh all   up, run и down (down — и при ошибке)
#   tools/hetzner-room.sh up    сервер, два пустых диска по 10 ГБ и образ
#   tools/hetzner-room.sh run   проверка; файлы за собой удаляет
#   tools/hetzner-room.sh down  удалить всё, что создал сценарий
#
# Ресурсы помечены wsos=room; сценарий трогает только их. Платно: сервер и два
# диска по 10 ГБ — около 0,02 € за прогон. `down` обязателен. Переменные — как
# у tools/hetzner-recovery.sh (HETZNER_API_TOKEN, SSH_KEY, LOCATION, TYPES).
set -euo pipefail
cd "$(dirname "$0")/.."
stand=room app_js=room.js app_manifest=manifests/room-files.toml app_probe=/ disks=2
source tools/hetzner-stand.sh
FILE_MIB=1000 # предел одного файла в userland/js/room.js
SMALL_MIB=${SMALL_MIB:-500}

small() { curl --silent --show-error --max-time "${2:-300}" "http://$ip:3001$1"; }

run() {
    ip=$(address) || die "нет стенда: сначала up"
    local i out total=0 files=0
    [[ $(small /) == room ]] || die "small не отвечает"
    for ((i = 1; i <= 20; i++)); do
        out=$(app "/fill?dir=/files&file=fill$i" 300) || die "big: файл $i: $out"
        files=$i
        total=$((total + ${out%% *}))
        [[ $out == "$FILE_MIB ok" ]] || break
    done
    [[ $out == *ENOSPC* ]] || die "/files не заполнен: $total МиБ, последний ответ: $out"
    ((total > 7000)) || die "big остановлена рано: $total МиБ"
    out=$(small "/put?dir=/files&mib=$SMALL_MIB")
    [[ $out == ok ]] || die "big остановлена на $total МиБ, small — $out"
    echo "ok   /files: big остановлена на $total МиБ, small записала $SMALL_MIB МиБ"
    out=$(small "/names?dir=/files&n=1000")
    [[ $out == "1000 ok" ]] || die "имена small: $out"
    echo "ok   small завела 1000 файлов"
    out=$(console log 200)
    grep -q "room kept for other programs\|left to other programs" <<<"$out" || die "причина отказа не названа: $(tail -5 <<<"$out")"
    echo "ok   причина отказа — в логе"
    for ((i = 1; i <= files; i++)); do app "/drop?dir=/files&file=fill$i" >/dev/null 2>&1 || true; done
    small "/drop?dir=/files&file=put" >/dev/null
}

case ${1:-} in
up | run | down) "$1" ;;
all)
    trap down EXIT
    up
    run
    ;;
*) sed -n '1d;/^#/!q;p' "$0"; exit 2 ;;
esac
