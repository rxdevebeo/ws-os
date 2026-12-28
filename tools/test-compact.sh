#!/usr/bin/env bash
# Сжатие баз SQLite, как его советует docs/DATA.md, в QEMU
# (manifests/compact.toml, userland/js/compact*.js). Программа всё время пишет:
#   - /data, auto_vacuum = INCREMENTAL: задание по расписанию укорачивает базу и
#     -wal, память возвращается машине, ни одна запись не потеряна;
#   - /data, auto_vacuum = NONE: разовая перестройка до старта программы; при
#     открытой базе она отказывает и ничего не меняет;
#   - /db: VACUUM с SQLITE_TMPDIR=/db не занимает /tmp, а без него упирается в
#     tmp_mib;
#   - файлы в памяти заняли 80 % предела — предупреждение, хотя data_mib нет.
# Части независимы: у каждой своя машина и диски, образ общий.
#   tools/test-compact.sh [data] [once] [db]   без имён — все, одновременно
#   MIB  сколько данных в базе (40)
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip compact: нет $BUN"; exit 0; }
source tools/env.sh
export HOST_PORT=${HOST_PORT:-18960}
if [[ -z ${COMPACT_PART:-} ]]; then
    parts=("$@")
    ((${#parts[@]})) || parts=(data once db)
    for part in "${parts[@]}"; do
        [[ $part =~ ^(data|once|db)$ ]] || { echo "нет части $part: data, once, db" >&2; exit 2; }
    done
    mkdir -p out
    keys=$PWD/out/test-compact-ssh
    rm -rf "$keys"
    mkdir "$keys"
    for key in host_ed25519 client; do ssh-keygen -q -t ed25519 -N '' -f "$keys/$key"; done
    cp "$keys/client.pub" "$keys/authorized_keys"
    pids=()
    trap 'kill "${pids[@]}" 2>/dev/null || true; wait; rm -rf "$keys" out/test-compact-*.img out/test-compact-*.work' EXIT
    ROOTFS=$(BUN=$BUN tools/bun-rootfs.sh) WSOS_SSH_DIR=$keys MANIFEST=manifests/compact.toml WSOS_TEST_ROUTES=1 \
        WSOS_TRUST_GATEWAY=1 PROFILE=${PROFILE:-release} OUT=out/test-compact-all.img tools/build.sh >out/test-compact-build.log 2>&1 ||
        { tail -20 out/test-compact-build.log; exit 1; }
    for part in "${parts[@]}"; do
        COMPACT_PART=$part HOST_PORT=$HOST_PORT WSOS_SSH_DIR=$keys tools/test-compact.sh >"out/test-compact-$part.out" 2>&1 &
        pids+=($!)
        HOST_PORT=$((HOST_PORT + 100))
    done
    bad=0
    for i in "${!pids[@]}"; do
        wait "${pids[i]}" || bad=1
        cat "out/test-compact-${parts[i]}.out"
    done
    exit "$bad"
fi
part=$COMPACT_PART
source tools/qemu-server.sh
mib=${MIB:-40}
work=out/test-compact-$part.work
keys=$WSOS_SSH_DIR
img=out/test-compact-$part.img
cp out/test-compact-all.img "$img"
rm -rf "$work"
mkdir "$work"
truncate -s 1G "$work/data.img" "$work/db.img"
export MEMORY=1G CPU=max TIMEOUT=600 APP_PORT=3000 \
    DATA_DISK=$work/data.img FILES_DISK=$work/db.img
app=http://127.0.0.1:$((HOST_PORT + 2))
get() { curl --silent --show-error --fail-with-body --max-time "${2:-900}" "$app$1" || fail "$1"; }
console() {
    timeout 900 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
# wait_count ТЕКСТ СКОЛЬКО СЕКУНД — столько строк с текстом в логе
wait_count() {
    for ((i = 0; i < $3; i++)); do
        (($(grep -ac "$1" "$log") >= $2)) && return 0
        sleep 1
    done
    return 1
}
boot() {
    start_server "compact-$part" "$img"
    trap 'kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true; rm -rf "$work"' EXIT
    wait_count 'compact app listening' 1 300 || fail "программа не запустилась: $(tail -4 "$log")"
}
# state ГДЕ — good big log failed size wal why
state() {
    local out
    out=$(get "/state?at=$1")
    read -r good big rows failed size wal why <<<"$out"
    [[ $good == ok && $failed == 0 ]] || fail "$1: $out"
}
# База на mib МиБ, из которых живых — десятая часть.
bloat() {
    get "/fill?at=$1&mib=$mib" >/dev/null
    state "$1"
    ((size > mib * 1000)) || fail "$1: база $size КиБ, ждали не меньше $mib МиБ"
    before=$size held=$(metric tmpfs_bytes)
    # Задание по расписанию может начать сразу после удаления.
    get "/shrink?at=$1" >/dev/null
    state "$1"
    kept=$big was=$rows
}
# База сжалась, строки целы, программа писала всё это время.
shrunk() {
    state "$1"
    ((size < before / 4 && big == kept && rows > was)) ||
        fail "$1: $before → $size КиБ, строк $kept → $big, записей $was → $rows"
}

part_data() {
    [[ $(get "/open?at=data&vacuum=INCREMENTAL") == "auto_vacuum 2" ]] || fail "auto_vacuum не включился"
    bloat data
    for ((i = 0; i < 80; i++)); do
        state data
        ((size < before / 4 && wal <= 1100)) && break
        sleep 5
    done
    shrunk data
    ((wal <= 1100)) || fail "-wal после сжатия: $wal КиБ"
    back=$(((held - $(metric tmpfs_bytes)) >> 20))
    ((back >= mib / 2)) || fail "машине вернулось $back МиБ из $((before >> 10))"
    echo "ok   /data: по расписанию $((before >> 10)) → $((size >> 10)) МиБ, памяти вернулось $back МиБ, записей при этом $((rows - was)), отказов нет"
}

part_db() {
    [[ $(get "/open?at=db&vacuum=NONE") == "auto_vacuum 0" ]] || fail "auto_vacuum в /db"
    bloat db
    out=$(console run compact-tmp 2>&1) && fail "VACUUM через /tmp в 1 МиБ прошёл: $out"
    wait_count 'compact-tmp\[[0-9]*\]: .*\(full\|SQLITE_FULL\|I/O\)' 1 60 || fail "отказ VACUUM не о месте: $(grep -a compact-tmp "$log" | tail -5)"
    state db
    ((size >= before && big == kept)) || fail "отказ VACUUM изменил базу: $size КиБ, строк $big"
    out=$(console run compact-db 2>&1) || fail "VACUUM в /db: $out; $(grep -a compact-db "$log" | tail -5)"
    shrunk db
    echo "ok   /db: VACUUM $((before >> 10)) → $((size >> 10)) МиБ мимо /tmp, записей при этом $((rows - was)), отказов нет; без SQLITE_TMPDIR — отказ, база цела"

    # Предел — четверть памяти без занятого загрузчиком: из 1 ГиБ это 217 МиБ.
    get "/ballast?mib=182" >/dev/null
    wait_count 'WARNING: files in memory at 8[0-9]%' 1 90 || fail "нет предупреждения о памяти под файлы: $(metric tmpfs_bytes)"
    sleep 12
    (($(grep -ac 'WARNING: files in memory at' "$log") == 1)) || fail "предупреждение повторяется"
    echo "ok   файлы в памяти на 80 % предела: предупреждение, одно"
}

# Прежняя база без auto_vacuum: новая на месте сжатой.
part_once() {
    [[ $(get "/open?at=data&vacuum=NONE") == "auto_vacuum 0" ]] || fail "новая база с auto_vacuum"
    bloat data
    out=$(console run compact-live 2>&1) && fail "перестройка при открытой базе прошла: $out"
    wait_count 'compact-live\[[0-9]*\]: .*\(locked\|BUSY\)' 1 60 || fail "отказ не о блокировке: $(grep -a compact-live "$log" | tail -5)"
    state data
    ((size >= before && big == kept)) || fail "отказ перестройки изменил базу: $size КиБ, строк $big"
    echo "ok   /data: перестройка при работающей программе отказывает, база цела"
    sleep 8 # фиксация тома — раз в 5 с
    state data
    was=$rows
    kill -9 "$qemu"
    wait "$qemu" 2>/dev/null || true
    boot
    log_has 'compact-once: done' || fail "перестройка до старта: $(grep -a compact-once "$log" | tail -5)"
    [[ $(get "/open?at=data") == "auto_vacuum 2" ]] || fail "auto_vacuum после перестройки"
    sleep 2 # программа снова пишет
    shrunk data
    [[ $(console volume ls .apps/app) != *app.db.new* ]] || fail "копия осталась"
    echo "ok   /data: перестройка до старта $((before >> 10)) → $((size >> 10)) МиБ, auto_vacuum включён"
}

boot
"part_$part"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
