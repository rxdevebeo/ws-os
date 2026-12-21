#!/usr/bin/env bash
# Разово ставим NVMe-вектор в ожидание перед IRET на BSP и AP. Программа
# должна пережить прерывания и дождаться таймера, а ISR — освободиться.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p out
work=$(mktemp -d out/test-nvme-irq.XXXXXX)
mkdir -p "$work/root/bin"
cat >"$work/manifest.toml" <<'EOF'
[program.irqcheck]
command = ["/bin/irqcheck"]
profile = "unrestricted"
restart = false
EOF

cat >"$work/check.c" <<'EOF'
static long call(long n, long a, long b, long c) {
    long result;
    __asm__ volatile ("syscall" : "=a"(result) : "a"(n), "D"(a), "S"(b), "d"(c)
                      : "rcx", "r11", "memory");
    return result;
}

void _start(void) {
    // Поток, занявший полный квант, планировщик переносит на AP при SMP=2.
    for (volatile unsigned i = 0; i < 2000000; ++i) {
    }
    const long duration[2] = {0, 20000000};
    if (call(35, (long)duration, 0, 0) != 0) {
        call(60, 1, 0, 0);
        __builtin_unreachable();
    }
    const char message[] = "user timer survived NVMe IRQ\n";
    call(1, 1, (long)message, sizeof(message) - 1);
    call(60, 0, 0, 0);
    __builtin_unreachable();
}
EOF
${CC:-cc} -Os -fno-builtin -fno-stack-protector -nostdlib -static -no-pie \
    -o "$work/root/bin/irqcheck" "$work/check.c"

if [[ -n ${NVME_IRQ_TEST_KERNEL:-} ]]; then
    python3 tools/bundle.py "$work/probe.ramdisk" --rootfs "$work/root" --manifest "$work/manifest.toml" >/dev/null
    "${NVME_TEST_IMAGE_TOOL:?set NVME_TEST_IMAGE_TOOL}" --bios "$NVME_IRQ_TEST_KERNEL" "$work/boot.img" "$work/probe.ramdisk"
else
    FIRMWARE=bios FEATURES=nvme-irq-test OUT="$work/boot.img" ROOTFS="$work/root" \
        MANIFEST="$work/manifest.toml" tools/build.sh >/dev/null
fi

vm=
stop() {
    if [[ -n $vm ]]; then
        kill "$vm" 2>/dev/null || true
        wait "$vm" 2>/dev/null || true
        vm=
    fi
}
trap stop EXIT
for cores in 1 2; do
    log="$work/smp-$cores.log"
    FIRMWARE=bios MACHINE=q35 IMG="$work/boot.img" SMP=$cores DISK= DATA_DISK= RELEASE_DISK= NETDEV=user,id=n0 \
        timeout "${TIMEOUT:-60}" tools/qemu.sh </dev/null >"$log" 2>&1 &
    vm=$!
    markers=('NVMe IRQ from BSP user mode acknowledged' 'user timer survived NVMe IRQ' 'exited with code 0')
    if ((cores == 2)); then
        markers+=('NVMe IRQ from AP user mode acknowledged')
    fi
    for marker in "${markers[@]}"; do
        until [[ -f $log ]] && grep -Fq -- "$marker" "$log"; do
            if ! kill -0 "$vm" 2>/dev/null; then
                echo "FAIL NVMe IRQ: missing '$marker' in $log" >&2
                exit 1
            fi
            sleep 0.2
        done
    done
    stop
done
echo "ok   NVMe IRQ from BSP and AP user mode ($work)"
