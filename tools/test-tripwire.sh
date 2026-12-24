#!/usr/bin/env bash
# Растяжки в ядре (kernel/src/tripwire.rs) в QEMU:
#   - сборка проверки портит себя по очереди: CR0.WP, SMEP, LSTAR, запись IDT,
#     право записи у страницы кода, сам код — каждая порча замечена;
#   - без режима проверки порча кода — запись в отчёт о сбое и перезагрузка.
# Что на целом ядре растяжки молчат, проверяют остальные сценарии: у них в
# логе не должно быть EXCEPTION.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/log.sh
export PROFILE=${PROFILE:-release}
img=out/test-tripwire.img log=out/test-tripwire.log
fail() {
    echo "FAIL tripwire: $*, лог: $log" >&2
    exit 1
}
WSOS_TRIPWIRE_TEST=1 OUT=$img tools/build.sh >/dev/null
: >"$log" # не принять прошлый лог за нынешний
IMG=$img CPU=max SMP=${SMP:-2} timeout "${TIMEOUT:-300}" tools/qemu.sh </dev/null >"$log" 2>&1 &
qemu=$!
trap 'kill $qemu 2>/dev/null || true' EXIT
for _ in $(seq "${TIMEOUT:-300}"); do
    grep -aq "EXCEPTION\|panicked" "$log" && break
    kill -0 "$qemu" 2>/dev/null || break
    sleep 1
done
sleep 5
grep -a -o "tripwire: armed: .*" "$log" || fail "эталон не снят"
grep -a "FAIL tripwire-test" "$log" && fail "порча не замечена"
for kind in wp smep lstar idt rights code; do
    grep -a -o "tripwire-test: $kind noticed in [0-9]* ms" "$log" || fail "$kind: нет итога"
done
log_has "caught: CR0 on CPU 0" && log_has "caught: CR4 on CPU 0" && log_has "caught: LSTAR on CPU 0" ||
    fail "причина названа неверно"
log_has "tripwire: EXCEPTION kernel tampering: read-only kernel memory at 0x[0-9a-f]* (+16 KiB) changed: rebooting" ||
    fail "порча кода не привела к перезагрузке"
log_has "panic: kernel base 0x" || fail "после порчи нет перезагрузки"
echo "ok   tripwire"
