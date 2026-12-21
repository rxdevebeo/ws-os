#!/usr/bin/env bash
# Задания по расписанию (kernel/src/schedule.rs, manifests/schedule.toml) в QEMU:
#   - tick (каждую минуту) запускается в начале минуты, два срока подряд;
#   - flaky падает — один повтор через 10 с, предупреждение, job_failures;
#   - slow не успевает за минуту — срок пропущен, запуски не наложились;
#     run slow с консоли, пока идёт запуск по расписанию, — отказ;
#   - yearly не запускается; jobs показывает следующий и последний запуск;
#   - reboot: идущее задание получает SIGTERM.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip schedule: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
source tools/env.sh
export HOST_PORT=${HOST_PORT:-18680}
source tools/qemu-server.sh

work=out/test-schedule
keys=$work/ssh
rm -rf "$work"
mkdir -p "$keys"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
export ROOTFS=$rootfs MANIFEST=manifests/schedule.toml MEMORY=2G CPU=max TIMEOUT=300 APP_PORT=3000
console() {
    timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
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
value() { console metrics | awk -v n="$1" '$1 == n { print $2 }'; }

start_server schedule
trap 'rm -rf "$keys"; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT

wait_count 'slow ran' 1 180 || fail "slow не запустился"
out=$(console run slow || true)
grep -q 'already running' <<<"$out" || fail "run slow поверх запуска по расписанию: $out"
echo "ok   run slow: уже выполняется"

wait_count 'tick ran' 2 150 || fail "tick: $(grep -ac 'tick ran' "$log") запусков"
# Запуск — в первые секунды минуты (TCG медленный: запас 30 с).
last=$(console jobs | awk '/^tick .*last/ { print }')
sec=$(sed -n 's/.*last [0-9-]* [0-9]*:[0-9]*:\([0-9]*\):.*/\1/p' <<<"$last")
[[ -n $sec && 10#$sec -lt 30 ]] || fail "tick не в начале минуты: $last"
grep -q 'code 0' <<<"$last" || fail "jobs: $last"
echo "ok   tick: каждую минуту ($last)"

wait_count 'job flaky: failed with code 3 (2 attempts)' 1 60 || fail "flaky: нет предупреждения"
grep -aq 'job flaky: failed with code 3, retry 1 of 1 in 10 s' "$log" || fail "flaky: нет повтора"
(($(value job_failures) >= 2)) || fail "job_failures $(value job_failures)"
echo "ok   flaky: повтор через 10 с, предупреждение, job_failures $(value job_failures)"

wait_count 'job slow: still busy at its next time' 1 120 || fail "slow: срок не пропущен"
(($(value job_skipped) >= 1)) || fail "job_skipped $(value job_skipped)"
echo "ok   slow: срок пропущен, запуски не наложились"

grep -aq 'yearly ran' "$log" && fail "yearly запустился"
console jobs | grep -q '^yearly .*next [0-9]*-02-29 00:00:00, not run since boot' || fail "jobs: $(console jobs)"
echo "ok   yearly: ждёт 29 февраля"

n=$(grep -ac 'slow ran' "$log")
wait_count 'slow ran' $((n + 1)) 120 || fail "slow не запустился снова"
console reboot >/dev/null 2>&1 || true
wait_count 'slow got SIGTERM' 1 60 || fail "reboot: slow не получил SIGTERM"
echo "ok   reboot: идущее задание остановлено SIGTERM"
grep -aq "EXCEPTION\|panicked" "$log" && fail "ошибка в логе ядра"
true
