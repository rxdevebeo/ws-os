#!/usr/bin/env bash
# Часы без PIT и таблицы ACPI в QEMU (kernel/src/acpi.rs, kernel/src/time.rs):
#   1. ядро разбирает ACPI: MADT, PM timer, HPET, регистр сброса, MCFG;
#   2. TSC калибруется по ACPI PM timer и по HPET (сборка с
#      WSOS_TSC_CALIBRATION=pm и hpet), частота — в пределах 2% от замера
#      по PIT;
#   3. машина без PIT (-machine pit=off): ядро само переходит на таймер ACPI.
# BIOS-образы: в WSL нет OVMF. KVM не нужен.
set -euo pipefail
cd "$(dirname "$0")/.."

TIMEOUT=${TIMEOUT:-180}
QEMU_SUCCESS=33   # (0x10 << 1) | 1, см. kernel/src/qemu.rs
export FIRMWARE=${FIRMWARE:-bios}

# boot ИМЯ [переменные сборки...] — образ с qemu-exit; MACHINE — из окружения.
boot() {
    local name=$1; shift
    local img=out/test-$name.img log=out/test-$name.log code=0
    env "$@" FEATURES=qemu-exit OUT=$img tools/build.sh >/dev/null
    IMG=$img timeout "$TIMEOUT" tools/qemu.sh </dev/null >"$log" 2>&1 || code=$?
    [[ $code -eq $QEMU_SUCCESS ]] || { echo "FAIL $name: код выхода QEMU $code, лог: $log"; exit 1; }
    grep -q "stage 1 complete" "$log" || { echo "FAIL $name: нет stage 1 complete, лог: $log"; exit 1; }
}

# mhz ЛОГ — частота TSC из лога, кГц.
khz() { grep -a -o 'time: TSC [0-9]*\.[0-9]* MHz' "$1" | head -1 | awk '{ split($3, a, "."); print a[1] * 1000 + a[2] }'; }

boot timers-pit
log=out/test-timers-pit.log
for p in "acpi: MADT: 1 CPUs" "PM timer: port" "HPET: 0x" "reset: I/O 0xcf9" "MCFG: segment 0" "from PIT"; do
    grep -aq -- "$p" "$log" || { echo "FAIL timers-pit: нет «$p», лог: $log"; exit 1; }
done
pit=$(khz "$log")
echo "ok   ACPI разобран, TSC по PIT: $pit кГц"

for src in pm hpet; do
    boot "timers-$src" WSOS_TSC_CALIBRATION=$src
    log=out/test-timers-$src.log
    want=$([[ $src == pm ]] && echo "from ACPI PM timer" || echo "from HPET")
    grep -aq "$want" "$log" || { echo "FAIL timers-$src: нет «$want»: $(grep -a 'time: TSC' "$log")"; exit 1; }
    got=$(khz "$log")
    diff=$(( (got > pit ? got - pit : pit - got) * 1000 / pit ))
    ((diff <= 20)) || { echo "FAIL timers-$src: $got кГц против $pit по PIT (${diff}‰)"; exit 1; }
    echo "ok   TSC $want: $got кГц, от PIT ${diff}‰"
done

MACHINE=q35,pit=off boot timers-nopit
log=out/test-timers-nopit.log
grep -aq "from ACPI PM timer" "$log" || { echo "FAIL timers-nopit: $(grep -a 'time: TSC' "$log")"; exit 1; }
echo "ok   машина без PIT: TSC по ACPI PM timer ($(khz "$log") кГц)"
