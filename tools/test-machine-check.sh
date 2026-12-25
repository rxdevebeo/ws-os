#!/usr/bin/env bash
# Отказ железа (#MC) в QEMU: монитор (`mce`) вносит неисправимую ошибку на
# CPU 1, затем в другой загрузке — на CPU 0. Причина — в логе, машина
# сброшена; раньше без CR4.MCE был бы сброс без единой строки.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
source tools/log.sh
mkdir -p out
work=$(mktemp -d out/test-machine-check.XXXXXX)
vm=
cleanup() {
    [[ -z $vm ]] || { kill "$vm" 2>/dev/null; wait "$vm" 2>/dev/null; } || true
    rm -rf -- "$work"
}
trap cleanup EXIT
log=out/test-machine-check.log
fail() {
    echo "FAIL machine-check: $*, лог: $log"
    exit 1
}
port=${QMP_PORT:-$((20000 + RANDOM % 20000))}
OUT=$work/plain.img tools/build.sh >"$work/build.log" 2>&1 || { tail -20 "$work/build.log"; exit 1; }
for cpu in 1 0; do
    : >"$log" # не принять прошлый лог за нынешний
    SMP=2 QMP_PORT=$port IMG=$work/plain.img timeout "${TIMEOUT:-240}" tools/qemu.sh </dev/null >"$log" 2>&1 &
    vm=$!
    for ((i = 0; i < 120; i++)); do
        grep -aq "stage 1 complete" "$log" && break
        kill -0 "$vm" 2>/dev/null || fail "машина не загрузилась"
        sleep 1
    done
    log_has "stage 1 complete" || fail "машина не загрузилась за 120 с"
    sleep 5
    # Банк 1: VAL, UC, EN, PCC; MCG_STATUS: MCIP, RIPV.
    tools/qmp.py "127.0.0.1:$port" human-monitor-command \
        "{\"command-line\": \"mce $cpu 1 0xb200000000000000 0x5 0 0\"}" >/dev/null
    for ((i = 0; i < 60; i++)); do
        kill -0 "$vm" 2>/dev/null || break
        sleep 1
    done
    ! kill -0 "$vm" 2>/dev/null || fail "CPU $cpu: машина не сброшена"
    wait "$vm" || true
    vm=
    log_has "EXCEPTION machine check at rip=" || fail "CPU $cpu: нет причины в логе"
    echo "ok   machine-check: CPU $cpu — причина в логе, машина сброшена"
done
