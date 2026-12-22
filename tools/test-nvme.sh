#!/usr/bin/env bash
# Чтение трёх namespaces с LBA 512/4096 в QEMU: по блоку и пачками (много
# команд сразу, склейка соседних блоков, буферы не по границе страницы).
# 256 команд подряд проверяют переход через конец кольца.
# NVME_TEST_IMAGE — готовый BIOS-образ ядра с фичей nvme-test.
set -euo pipefail
cd "$(dirname "$0")/.."

case "${1:-}" in
    "") ;;
    --polling) NVME_TEST_MSIX_SIZE=1 ;;
    *) echo "usage: $0 [--polling]" >&2; exit 2 ;;
esac

mkdir -p out
work=$(mktemp -d out/test-nvme.XXXXXX)
img=${NVME_TEST_IMAGE:-$work/wsos.img}
if [[ -z ${NVME_TEST_IMAGE:-} ]]; then
    FIRMWARE=bios FEATURES=nvme-test OUT=$img tools/build.sh >/dev/null
fi

python3 - "$work" >"$work/expected" <<'PY'
from pathlib import Path
from sys import argv

work = Path(argv[1])
mask = (1 << 64) - 1

def store_hash(block):
    value = 0xcbf29ce484222325 ^ len(block)
    for off in range(0, len(block), 8):
        value ^= int.from_bytes(block[off:off + 8], "little")
        value = (value * 0x100000001b3) & mask
        value ^= value >> 29
    value ^= value >> 33
    value = (value * 0xff51afd7ed558ccd) & mask
    return value ^ (value >> 33)

for nsid, lba in enumerate((512, 4096, 512), 1):
    with (work / f"ns{nsid}.img").open("wb") as image:
        image.truncate(1024 * 1024)
        for block in range(256):
            data = bytes((i * (nsid * 2 + 1) + block * 71) % 256 for i in range(4096))
            image.write(data)
            if block >= 2:
                continue
            print(f"ns {nsid}: block {block}, hash {store_hash(data):016x}")
    print(f"ns {nsid}: {lba}-byte LBA, 256 blocks")
print("readable namespaces: 3")
print("read after cancellation passed")
print("synchronous read preserved the pending read")
print("batch of 256 blocks: up to ")
print("batch of 256 blocks in reverse: up to 24 commands at once")
print("unaligned buffers passed")
print("polled batch passed")
PY

msix_size=${NVME_TEST_MSIX_SIZE:-65}
args=(-device "nvme,id=nvme0,serial=WSOS-TEST,msix_qsize=$msix_size")
if [[ $msix_size == 1 ]]; then
    echo "I/O uses polling" >>"$work/expected"
else
    printf '%s\n' 'MSI-X woke the waiter for I/O queue 1' \
        'MSI-X woke the waiter for I/O queue 2' >>"$work/expected"
fi
for ns in 1 2 3; do
    lba=512
    [[ $ns == 2 ]] && lba=4096
    args+=(-drive "if=none,id=ns$ns,format=raw,file=$work/ns$ns.img"
        -device "nvme-ns,bus=nvme0,drive=ns$ns,nsid=$ns,logical_block_size=$lba,physical_block_size=$lba")
done
sha256sum "$work"/ns*.img >"$work/before"

code=0
FIRMWARE=bios MACHINE=q35 IMG=$img DISK= DATA_DISK= RELEASE_DISK= NETDEV=user,id=n0 \
    timeout "${TIMEOUT:-180}" tools/qemu.sh "${args[@]}" </dev/null >"$work/serial.log" 2>&1 || code=$?
if [[ $code != 33 ]]; then
    echo "FAIL NVMe: QEMU exit $code, log $work/serial.log" >&2
    exit 1
fi
while IFS= read -r line; do
    if ! grep -Fq -- "$line" "$work/serial.log"; then
        echo "FAIL NVMe: missing '$line' in $work/serial.log" >&2
        exit 1
    fi
done <"$work/expected"
sha256sum --status -c "$work/before"
echo "ok   NVMe read ($work)"
