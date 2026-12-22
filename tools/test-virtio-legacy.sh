#!/usr/bin/env bash
# Старый интерфейс virtio (kernel/src/virtio/pci.rs) в QEMU: устройства без
# virtio 1.0 и с кольцами длиннее, чем нужно ядру (VIRTIO_LEGACY=1 в
# tools/qemu.sh), как у машин `e2` в Compute Engine. Те же тесты, что и у 1.0:
# HTTP, сбросы карты при испорченных завершениях, том на virtio-blk и virtio-scsi.
#   PARTS  части: net fault blk scsi, по умолчанию все
set -euo pipefail
cd "$(dirname "$0")/.."
export VIRTIO_LEGACY=1
legacy() { # legacy ЛОГ УСТРОЙСТВО...
    local log=$1 kind
    shift
    for kind in "$@"; do
        grep -aq "virtio: .*: $kind, legacy interface at I/O" "$log" || {
            echo "FAIL virtio-legacy: $kind — не старый интерфейс, лог: $log"
            exit 1
        }
    done
}
for part in ${PARTS:-net fault blk scsi}; do
    case $part in
        net)
            tools/test-net.sh
            legacy out/test-net.log Network EntropySource
            ;;
        fault)
            tools/test-virtio-fault.sh
            legacy out/test-virtio-fault.log Network
            ;;
        blk)
            DATA_BUS=blk tools/test-volume.sh
            legacy out/test-volume.log.boot2 Network Block
            ;;
        scsi)
            DATA_BUS=scsi tools/test-volume.sh
            legacy out/test-volume.log.boot2 Network ScsiHost
            ;;
        *) echo "нет части $part" >&2; exit 2 ;;
    esac
    echo "ok   virtio-legacy: $part"
done
