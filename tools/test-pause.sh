#!/usr/bin/env bash
# Машину приостановили снаружи дольше предела программного сторожа
# (kernel/src/watchdog.rs, 45 с), как при снимке или переносе: исполнитель
# исправен, и сброса быть не должно. Пауза короче предела iTCO (60 с): он
# аппаратный и о ней не знает.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
source tools/qemu-server.sh
export TIMEOUT=${TIMEOUT:-300} SMP=${SMP:-2}
start_server pause
sleep 3
pid=$(pgrep -P "$qemu" qemu-system || echo "$qemu")
for k in 1 2; do
    kill -STOP "$pid"
    sleep 50
    kill -CONT "$pid"
    sleep 5
    kill -0 "$pid" 2>/dev/null || fail "машина сброшена после паузы $k: $(grep -a 'watchdog' "$log" | grep -v metrics: | tail -2)"
    curl --silent --fail --max-time 10 --retry 5 --retry-all-errors --output /dev/null "$url/healthz" ||
        fail "сервер не отвечает после паузы $k"
done
grep -aq "executor stuck" "$log" && fail "сторож принял паузу за зависание"
echo "ok   две паузы машины по 50 с: сторож их не считает, сервер отвечает"
