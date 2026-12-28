#!/usr/bin/env bash
# Программа с пределами больше всей машины заполняет /tmp и /db, пока ядро не
# откажет: соседке остаётся обещанное место (store/src/room.rs), и она пишет.
# Программа без своих ключей сохраняет в /tmp тело запроса наибольшего размера
# (раньше на 1 ГБ — 32 МиБ из 64), а tmp_mib больше обычного предела /tmp
# поднимает его. Случай names, машина с 4 ГБ: область без data_files заводит
# 5000 файлов в /data (раньше — 2048 при любой памяти).
#   tools/test-room.sh [room|names]
set -euo pipefail
cd "$(dirname "$0")/.."
what=${1:-room}
[[ $what =~ ^(room|names)$ ]] || { echo "нет случая $what: room, names" >&2; exit 2; }
[[ $what == room ]] || MEMORY=${MEMORY:-4G}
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
if [[ $what == names ]]; then
    # /data бывает только с томом.
    export DATA_DISK=out/test-room-data.img MANIFEST=out/test-room-names.toml
    rm -f "$DATA_DISK"
    truncate -s 256M "$DATA_DISK"
    { echo "volume = true"; cat manifests/room.toml; } >"$MANIFEST"
fi
big=http://127.0.0.1:$((HOST_PORT + 2))
small=http://127.0.0.1:$((HOST_PORT + 3))
get() { curl --silent --show-error --max-time 400 "$1"; }
start_server room
for ((i = 0; i < 180; i++)); do
    [[ $(get "$big/" 2>/dev/null) == room && $(get "$small/" 2>/dev/null) == room ]] && break
    sleep 1
done
((i < 180)) || fail "программы не запустились: $(tail -4 "$log")"
if [[ $what == names ]]; then
    names=$(get "$small/names?dir=/data&n=5000")
    [[ $names == "5000 ok" ]] || fail "имена /data без data_files: $names"
    echo "ok   small без data_files завела 5000 файлов в /data"
    log_lacks "panicked at" || fail "ядро упало"
    exit 0
fi
bad=0
# check КАТАЛОГ МИБ — сколько соседке обещано
check() {
    local out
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
out=$(get "$small/put?dir=/tmp&mib=60")
if [[ $out == ok && $(get "$small/drop?dir=/tmp&file=put") == ok ]]; then
    echo "ok   /tmp без tmp_mib: small записала 60 МиБ"
else
    echo "FAIL room: /tmp без tmp_mib: 60 МиБ — $out"
    bad=1
fi
log_has "WARNING: tmp_mib of all processes is 4000 MiB" || { echo "FAIL room: о недостижимом tmp_mib не сказано"; bad=1; }
# Восьмая часть от 55 МиБ — на двоих: свой /tmp есть и у процесса HTTP.
check /tmp 3
((${full%% *} >= 90)) || { echo "FAIL room: tmp_mib = 4000, а big получила ${full% *} МиБ"; bad=1; }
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
log_lacks "panicked at" || fail "ядро упало"
((!bad)) || exit 1
log_has "left to other programs" && log_has "room kept for other programs" || fail "причина отказа не названа"
echo "ok   причина отказа — в логе"
