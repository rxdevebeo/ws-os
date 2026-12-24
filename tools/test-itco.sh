#!/usr/bin/env bash
# Аппаратный сторож iTCO (kernel/src/itco.rs) в QEMU q35, одно ядро:
#   1. сторож найден и взведён; 20 с сервер отвечает — исполнитель кормит
#      таймер (сборка itco-test: истечение 3 с, сброс после второго);
#   2. исполнитель зависает с выключенными прерываниями — программный сторож
#      этого на одном ядре не видит, машину сбрасывает iTCO (QEMU с
#      -no-reboot завершается).
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
source tools/qemu-server.sh
export TIMEOUT=${TIMEOUT:-180} SMP=1
FEATURES=itco-test start_server itco
log_has "itco: ICH9 TCO watchdog at I/O" || fail "сторож не найден: $(grep -a itco "$log" | head -3)"
for ((i = 0; i < 12; i++)); do
    curl --silent --fail --max-time 5 "$url/healthz" >/dev/null || fail "сервер не ответил на $i-й секунде"
    sleep 1
done
# Без ожидания лога: следующее зависание уже скоро.
! grep -aq "itco-test: executor hangs" "$log" || fail "зависание раньше проверки"
echo "ok   iTCO взведён, исполнитель его кормит: сервер отвечает дольше двух истечений таймера"
for ((i = 0; i < 90; i++)); do
    kill -0 "$qemu" 2>/dev/null || break
    sleep 1
done
kill -0 "$qemu" 2>/dev/null && fail "машина не сброшена за 90 с после зависания"
log_has "itco-test: executor hangs" || fail "зависания не было"
log_lacks "watchdog: CPU 0 executor stuck\|watchdog\].*rebooting" || fail "сбросил программный сторож, а не iTCO"
echo "ok   исполнитель завис с выключенными прерываниями на одном ядре: машину сбросил iTCO"
