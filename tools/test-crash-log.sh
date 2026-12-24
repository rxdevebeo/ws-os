#!/usr/bin/env bash
# Сбой ядра посреди вывода лога (serial::flush_fatal): исключение прерывает
# владельца лока лога, сборка log-fault-test. Ядро не ждёт лога и
# сбрасывает машину; раньше оно зависало навсегда.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
source tools/log.sh
mkdir -p out
work=$(mktemp -d out/test-crash-log.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
log=out/test-crash-log.log
code=0
FEATURES=qemu-exit,log-fault-test OUT=$work/fault.img tools/build.sh >"$work/build.log" 2>&1 ||
    { tail -20 "$work/build.log"; exit 1; }
IMG=$work/fault.img timeout "${TIMEOUT:-180}" tools/qemu.sh </dev/null >"$log" 2>&1 || code=$?
[[ $code == 33 ]] || { echo "FAIL crash-log: код QEMU $code (124 — ядро зависло), лог: $log"; exit 1; }
log_has "EXCEPTION page fault" || { echo "FAIL crash-log: нет причины, лог: $log"; exit 1; }
echo "ok   crash-log: сбой под локом лога не мешает сбросу"
