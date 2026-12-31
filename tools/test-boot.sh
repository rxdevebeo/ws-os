#!/usr/bin/env bash
# Автоматическая проверка этапа 1 в QEMU:
#   1. ядро загружается и проходит самопроверку;
#   2. намеренный page fault выводит причину и адрес в COM1;
#   3. ядро платформы hetzner собирается без лишних драйверов и загружается;
#   4. запись в код ядра по адресу в отображении физической памяти —
#      отказ страницы (memory::protect_kernel_image);
#   5. запись под дно стека ядра другого процессора — отказ страницы
#      (защитная страница, memory::map_stack);
#   6. база ядра у каждой загрузки своя (KASLR), адрес сбоя по ней
#      раскрывается в функцию (tools/kernel-trace.py);
#   7. куча ядра из обработчика прерывания — предупреждение в отладочной сборке;
#   8. куча растёт до предела и отдаёт пустые куски (memory::heap_grow), а полная
#      возвращает себе свободные блоки из списков классов (memory::reclaim);
#   9. машина без экрана (UEFI и BIOS): загрузчик пишет журнал в COM1, ядро загружается.
set -euo pipefail
cd "$(dirname "$0")/.."

TIMEOUT=${TIMEOUT:-180}
QEMU_SUCCESS=33   # (0x10 << 1) | 1, см. kernel/src/qemu.rs

run() {
    local name=$1 features=$2; shift 2
    local img=out/test-$name.img log=out/test-$name.log
    PLATFORM=${PLATFORM:-} FEATURES=$features OUT=$img tools/build.sh >/dev/null
    local code=0
    IMG=$img timeout "$TIMEOUT" tools/qemu.sh </dev/null >"$log" 2>&1 || code=$?
    if [[ $code -ne $QEMU_SUCCESS ]]; then
        echo "FAIL $name: код выхода QEMU $code (ожидался $QEMU_SUCCESS), лог: $log"
        return 1
    fi
    for pattern in "$@"; do
        if ! grep -q -- "$pattern" "$log"; then
            echo "FAIL $name: в логе нет «$pattern», лог: $log"
            return 1
        fi
    done
    echo "ok   $name"
}

run boot qemu-exit \
    "kernel_main: WS-OS" "GDT, TSS and IDT loaded" "time: TSC" "mem: heap" \
    "heap ok" "via physical mapping" "returned from breakpoint" "stage 1 complete" \
    "drivers: built: virtio-net, ena, gVNIC, e1000, netvsc, mana, virtio-disk, nvme, ahci, storvsc, fbcon, itco" \
    "no writable and executable kernel pages"
# KASLR: тот же образ ещё раз — другая база ядра и отображения памяти.
where() { grep -a -o -m 1 "$1 0x[0-9a-f]*" "$2"; }
cp out/test-boot.log out/test-kaslr-1.log
IMG=out/test-boot.img timeout "$TIMEOUT" tools/qemu.sh </dev/null >out/test-kaslr-2.log 2>&1 || true
for what in "kernel base" "physical memory mapped at" "MMIO window at"; do
    one=$(where "$what" out/test-kaslr-1.log) two=$(where "$what" out/test-kaslr-2.log)
    if [[ -z $one || -z $two || $one == "$two" ]]; then
        echo "FAIL kaslr: «$one» и «$two»: адрес не меняется от загрузки к загрузке"
        exit 1
    fi
done
echo "ok   kaslr"
# Машина без экрана: журнал загрузчика — в COM1 (vendor/bootloader). У BIOS без
# видеокарты нет и режимов VESA (аудит 2026-12-24, GB-5).
headless() { # прошивка, образ, строка загрузчика
    local code=0 log=out/test-headless-$1.log pattern
    FIRMWARE=$1 IMG=$2 timeout "$TIMEOUT" tools/qemu.sh -vga none </dev/null >"$log" 2>&1 || code=$?
    for pattern in "No framebuffer" "$3" "stage 1 complete"; do
        if [[ $code -ne $QEMU_SUCCESS ]] || ! grep -aq -- "$pattern" "$log"; then
            echo "FAIL headless-$1: код выхода QEMU $code, нужна строка «$pattern», лог: $log"
            exit 1
        fi
    done
    echo "ok   headless-$1"
}
[[ ${FIRMWARE:-uefi} != uefi ]] || headless uefi out/test-boot.img "UEFI bootloader started"
FIRMWARE=bios run boot-bios qemu-exit "stage 1 complete"
headless bios out/test-boot-bios.img "BIOS boot"
# Ядро платформы (PLATFORM=, kernel/Cargo.toml): только её драйверы.
PLATFORM=hetzner run platform-hetzner qemu-exit \
    "drivers: built: virtio-net, virtio-disk, fbcon" "stage 1 complete"
run fault qemu-exit,fault-test \
    "triggering page fault" "EXCEPTION page fault" "cr2=0xdeadbeef000"
# Намеренный сбой — в kernel_main: имя находится по базе из того же лога.
if ! python3 -I tools/kernel-trace.py out/test-fault.log "$(source tools/env.sh && echo "$WSOS_TARGET_DIR")/x86_64-unknown-none/${PROFILE:-debug}/wsos-kernel" |
    grep -aA 12 "EXCEPTION page fault" | grep -a "wsos_kernel::kernel_main" >/dev/null; then
    echo "FAIL fault: tools/kernel-trace.py не нашёл функцию, лог: out/test-fault.log"
    exit 1
fi
echo "ok   kernel-trace"
# Код ядра без записи и во втором адресе — в отображении физической памяти.
run wp qemu-exit,wp-test \
    "kernel image read-only in the physical mapping too" "wp-test: writing to kernel code" \
    "EXCEPTION page fault" "PROTECTION_VIOLATION | CAUSED_BY_WRITE"
# Стеки ядра под защитными страницами (memory::map_stack): запись под дно
# стека CPU 1 — отказ страницы по этому адресу, а не порча соседней памяти.
SMP=2 run guard qemu-exit,guard-test \
    "CPU 0 interrupt stacks moved under guard pages" "2 CPUs: 1 more started" \
    "guard-test: writing below the kernel stack" "EXCEPTION page fault"
# Полная куча возвращает себе свободные блоки из списков классов размера.
# 1 ГБ: на 256 МБ начальная куча уже равна пределу.
MEMORY=1G run heap-reclaim qemu-exit,heap-reclaim-test \
    "heap-reclaim-test: the heap grew and gave everything back" \
    "heap-reclaim-test: a full heap got a block back from the class lists" \
    "heap-reclaim-test: the window returned every frame"
# Куча из обработчика прерывания поверх кода ядра — предупреждение в
# отладочной сборке (interrupts::heap_in_irq).
if [[ ${PROFILE:-debug} == debug ]]; then
    run heap-irq qemu-exit,heap-irq-test \
        "heap-irq-test: allocating inside the kick interrupt" \
        "WARNING: kernel heap alloc inside interrupt vector"
else
    echo "skip heap-irq: проверка кучи есть только в отладочной сборке"
fi
guard_addr=$(grep -a -o 'guard-test: writing below the kernel stack of CPU 1 at 0x[0-9a-f]*' out/test-guard.log | grep -o '0x[0-9a-f]*$')
if ! grep -a -q -F "cr2=$guard_addr, error=PageFaultErrorCode(CAUSED_BY_WRITE)" out/test-guard.log; then
    echo "FAIL guard: нет отказа страницы от записи по адресу $guard_addr, лог: out/test-guard.log"
    exit 1
fi
