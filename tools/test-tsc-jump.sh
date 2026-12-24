#!/usr/bin/env bash
# Скачок счётчика тактов в QEMU: ядро с фичей tsc-jump-test
# (kernel/src/watchdog.rs). Вперёд на 60 с, как после паузы машины, — сторож
# прощает, и ядро работает дальше; назад на 65 с, как после снимка, — сроки
# больше не наступят, и машина перезагружается с причиной в логе. С одним
# ядром и с двумя.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/log.sh
mkdir -p out
work=$(mktemp -d out/test-tsc-jump.XXXXXX)
qemu=
trap '[[ -z $qemu ]] || kill "$qemu" 2>/dev/null || true' EXIT
fail() { echo "FAIL tsc-jump: $*, лог: $log" >&2; exit 1; }

log=$work/build.log
FEATURES=tsc-jump-test OUT=$work/wsos.img tools/build.sh >"$log" 2>&1 || fail "сборка"
for smp in 1 2; do
    log=$work/smp$smp.log
    SMP=$smp IMG=$work/wsos.img tools/qemu.sh </dev/null >"$log" 2>&1 &
    qemu=$!
    for ((i = 0; i < 180; i++)); do
        kill -0 $qemu 2>/dev/null || break
        sleep 1
    done
    kill -0 $qemu 2>/dev/null && fail "машина не перезагрузилась после скачка назад"
    status=0; wait $qemu || status=$?
    qemu=
    log_has "tsc-jump-test: running after 60 s, resumed 1, fired 0" || fail "ядро не пережило скачок вперёд: $(tail -3 "$log")"
    log_has "TSC went back by .* rebooting" || fail "нет причины перезагрузки: $(tail -3 "$log")"
    grep -aq "running after -65 s\|panicked" "$log" && fail "скачок назад не замечен или паника"
    ((status == 0)) || fail "QEMU завершился с кодом $status, а не сбросом машины"
    echo "ok   ядер $smp: скачок вперёд на 60 с прощён, назад на 65 с — перезагрузка с причиной"
done
echo "ok   tsc-jump"
