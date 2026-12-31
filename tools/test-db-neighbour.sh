#!/usr/bin/env bash
# Массовая запись в /db рядом с базой соседа (kernel/src/dbstore.rs, admit;
# store/src/pace.rs) в QEMU: те же программы, что в tools/test-quota.sh, но
# файлы — в /db.
#   - диск ступенями медленнее (QMP): p99 транзакции рядом с массовой записью
#     соседа — против одиночной на той же скорости, сосед продвигается;
#   - пишут шесть соседей сразу: они делят порцию, и транзакция ждёт не шесть;
#   - сосед крутит fsync: p99 — не больше нескольких фиксаций.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip db-neighbour: нет $BUN"; exit 0; }
source tools/env.sh
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
source tools/qemu-server.sh
work=out/test-db-neighbour
rm -rf "$work"
mkdir -p "$work"
truncate -s 1G "$work/db.img"
cat >"$work/m.toml" <<TOML
gateway_deadline_ms = 0

[program.db]
command = ["/bin/bun", "/app/quota-db.js"]
profile = "bun"
file_locks = true
port = 3000
db = true
env = ["QUOTA_DIR=/db"]

[program.hog]
command = ["/bin/bun", "/app/quota-hog.js"]
profile = "bun"
restart = true
outbound = ["127.0.0.1:3000"]
db = true
env = ["QUOTA_NAME=hog", "QUOTA_DIR=/db"]
TOML
for n in 2 3 4 5 6; do
    cat >>"$work/m.toml" <<TOML

[program.hog$n]
command = ["/bin/bun", "/app/quota-hog.js"]
profile = "bun"
restart = true
outbound = ["127.0.0.1:3000"]
db = true
env = ["QUOTA_NAME=hog$n", "QUOTA_DIR=/db"]
TOML
done
# Замер задержки: в отладочном ядре время уходит на суммы страниц, а не на диск.
export PROFILE=${PROFILE:-release}
export ROOTFS=$rootfs MANIFEST=$work/m.toml MEMORY=2G CPU=max TIMEOUT=300 APP_PORT=3000 FILES_DISK=$work/db.img HOST_FLUSH=0
app=http://127.0.0.1:$((HOST_PORT + 2))
get() { curl --silent --show-error --fail-with-body --max-time "${2:-60}" "$app$1"; }
seen() { grep -ac "$1.*"$'\r' "$log" || true; }
wait_log() { # образец секунд [сколько раз]
    for ((i = 0; i < $2; i++)); do
        [[ $(seen "$1") -ge ${3:-1} ]] && return 0
        sleep 1
    done
    return 1
}
last() { grep -ao "$1.*"$'\r' "$log" | tail -1 | tr -d '\r'; }
phase() { get "/set?who=${2:-hog}&do=$1" >/dev/null || fail "фаза $1"; }
throttle() { # байт/с на запись
    qmp block_set_io_throttle "{\"device\": \"files\", \"bps\": 0, \"bps_rd\": 0, \"bps_wr\": $1, \"iops\": 0, \"iops_rd\": 0, \"iops_wr\": 0}" >/dev/null ||
        fail "qmp block_set_io_throttle"
}
# within МНОЖИТЕЛЬ — p99 рядом с соседом не больше одиночной × МНОЖИТЕЛЬ и добавки
within() {
    awk -v a="$(cut -d' ' -f3 <<<"$alone")" -v b="$(cut -d' ' -f3 <<<"$both")" -v k="$1" -v slack="${SLACK_MS:-150}" \
        'BEGIN { exit !(b <= k * a + slack) }'
}

start_server db-neighbour
for ((i = 0; i < 180; i++)); do
    get /rows 10 >/dev/null 2>&1 && break
    sleep 1
done
((i < 180)) || fail "база не отвечает: $(tail -3 "$log")"

beside() { # beside СКОРОСТЬ
    local speed=$1 n
    throttle "$speed"
    phase idle
    sleep 2
    alone=$(get "/lat?s=15&gap=10" 120) || fail "одиночная база: $alone"
    held=$(metric db_writes_held)
    n=$(seen "quota-hog: bulk wrote")
    phase bulk
    sleep 5
    both=$(get "/lat?s=20&gap=10" 200) || fail "база рядом с записью: $both"
    held=$(($(metric db_writes_held) - held))
    phase idle
    wait_log "quota-hog: bulk wrote" 120 $((n + 1)) || fail "hog не закончил запись"
    wrote=$(last "quota-hog: bulk wrote")
    echo "     диск $((speed >> 20)) МиБ/с (0 — без предела): одна — $alone; рядом — $both (число p50 p99 max, мс); ${wrote#quota-}, придержано $held"
    [[ $wrote =~ wrote\ ([0-9]+) ]] && ((BASH_REMATCH[1] > 0)) || fail "hog не продвигается: $wrote"
    within 2 || fail "p99 рядом с записью: $both против $alone"
    ((held > 0)) || fail "запись соседа не придержана"
}
for speed in 0 41943040 10485760 5242880; do beside $speed; done
echo "ok   p99 транзакции рядом с массовой записью в /db — в пределах, сосед продвигается"

throttle 20971520
sleep 2
alone=$(get "/lat?s=15&gap=10" 120) || fail "одиночная база: $alone"
for n in "" 2 3 4 5 6; do phase bulk "hog$n"; done
sleep 8
both=$(get "/lat?s=20&gap=10" 200) || fail "база рядом с шестью соседями: $both"
for n in "" 2 3 4 5 6; do phase idle "hog$n"; done
for n in 2 3 4 5 6; do
    wait_log "quota-hog$n: bulk wrote" 120 || fail "hog$n не закончил запись"
    [[ $(last "quota-hog$n: bulk wrote") =~ wrote\ ([0-9]+) ]] && ((BASH_REMATCH[1] > 0)) || fail "hog$n не продвигается"
done
within 2 || fail "p99 рядом с шестью соседями: $both против $alone"
echo "ok   шесть соседей пишут в /db: одна — $alone; рядом — $both (20 МиБ/с)"
throttle 0

alone=$(get "/lat?s=10&gap=10" 60)
phase sync
sleep 2
both=$(get "/lat?s=15&gap=10" 60) || fail "база рядом с fsync: $both"
phase idle
wait_log "quota-hog: sync made" 60 || fail "hog не закончил fsync"
within 3 || fail "p99 рядом с fsync: $both против $alone"
echo "ok   сосед крутит fsync: одна — $alone; рядом — $both; $(last "quota-hog: sync made" | cut -d' ' -f2-)"
[[ $(get /check) == ok ]] || fail "база повреждена: $(get /check)"
(($(metric db_commit_errors) == 0)) || fail "ошибки фиксаций"
echo "ok   db-neighbour"
