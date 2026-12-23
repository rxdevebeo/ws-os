#!/usr/bin/env bash
# Программа с пределами больше всей машины заполняет /tmp и /db, пока ядро не
# откажет: соседке остаётся обещанное место (store/src/room.rs), и она пишет.
#   tools/test-room.sh
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip room: нет $BUN"; exit 0; }
source tools/env.sh
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
mkdir -p out
disk=out/test-room-db.img
rm -f "$disk"
truncate -s 512M "$disk"
source tools/qemu-server.sh
export ROOTFS=$rootfs MANIFEST=manifests/room.toml MEMORY=${MEMORY:-1G} PROFILE=${PROFILE:-release} CPU=max TIMEOUT=900 APP_PORT=3000 TLS_PORT=3001 FILES_DISK=$disk
big=http://127.0.0.1:$((HOST_PORT + 2))
small=http://127.0.0.1:$((HOST_PORT + 3))
get() { curl --silent --show-error --max-time 400 "$1"; }
start_server room
for ((i = 0; i < 180; i++)); do
    [[ $(get "$big/" 2>/dev/null) == room && $(get "$small/" 2>/dev/null) == room ]] && break
    sleep 1
done
((i < 180)) || fail "программы не запустились: $(tail -4 "$log")"
bad=0
# check КАТАЛОГ МИБ — сколько соседке обещано
check() {
    local full out
    full=$(get "$big/fill?dir=$1")
    [[ $full == *ENOSPC* ]] || fail "$1 не заполнен: $full"
    out=$(get "$small/put?dir=$1&mib=$2")
    if [[ $out == ok ]]; then
        echo "ok   $1: big остановлена на ${full% *} МиБ, small записала $2 МиБ"
    else
        echo "FAIL room: $1: big остановлена на ${full% *} МиБ, small — $out"
        bad=1
    fi
}
# Восьмая часть от 55 МиБ — на двоих: свой /tmp есть и у процесса HTTP.
check /tmp 3
check /db 50
# Пустые файлы места не занимают, и предел имён — отдельный.
[[ $(get "$big/drop?dir=/db") == ok ]] || fail "файл big не удалён"
names=$(get "$big/names?dir=/db&n=70000")
[[ $names == *ENOSPC* ]] || fail "имена /db не кончились: $names"
moved=$(get "$big/rename?dir=/db")
rest=$(get "$small/names?dir=/db&n=1000")
if [[ $rest == "1000 ok" && $moved == ok ]]; then
    echo "ok   имена /db: big остановлена на ${names% *}, small завела 1000, перенос на новое имя проходит"
else
    echo "FAIL room: имена /db: big — $names, small — $rest, перенос — $moved"
    bad=1
fi
grep -a "used up" "$log" | tr -d '\r' | cut -c1-200 | sed 's/^/     /' || true
! grep -aq "panicked at" "$log" || fail "ядро упало"
((!bad)) || exit 1
grep -aq "left to other programs" "$log" && grep -aq "room kept for other programs" "$log" || fail "причина отказа не названа"
echo "ok   причина отказа — в логе"
