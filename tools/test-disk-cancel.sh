#!/usr/bin/env bash
# Брошенные запросы к диску в QEMU: ядро с фичей disk-cancel-test
# (kernel/src/blk/cancel_test.rs). Диск virtio (blk и scsi) замолкает при
# полной очереди: отмена пачки не должна останавливать таймер, а очередь
# после сброса должна ожить. Порт AHCI освобождается, если читатель ушёл
# после завершения команды, а после сбоя линии SATA порт сбрасывает её и
# читает дальше, но только с прежнего диска; короткий ответ о том, кто на линии,
# чужим диском не назван. Чтение, которое ничего не передало, — ошибка (virtio-blk, AHCI). Около минуты на шину.
#   DISK_CANCEL_IMG  готовый образ вместо сборки
#   DISK_CANCEL_BUS  шины через пробел (по умолчанию «blk scsi»)
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p out
work=$(mktemp -d out/test-disk-cancel.XXXXXX)
img=${DISK_CANCEL_IMG:-$work/wsos.img}
if [[ -z ${DISK_CANCEL_IMG:-} ]]; then
    FIRMWARE=bios FEATURES=disk-cancel-test ROOTFS='' OUT=$img tools/build.sh >/dev/null
fi
port=${HOST_PORT:-18790}
vm=
stop() {
    [[ -z $vm ]] || kill "$vm" 2>/dev/null || true
    [[ -z $vm ]] || wait "$vm" 2>/dev/null || true
    vm=
}
trap stop EXIT

# wait_log строка секунд
wait_log() {
    local until=$((SECONDS + $2))
    until grep -Fq -- "$1" "$log" 2>/dev/null; do
        if grep -aq "FAIL disk-cancel: virtio" "$log" 2>/dev/null || ! kill -0 "$vm" 2>/dev/null || ((SECONDS >= until)); then
            grep -a "disk-cancel\|panicked\|disk queue" "$log" >&2 || true
            echo "FAIL disk-cancel $bus: нет строки «$1», лог: $log" >&2
            exit 1
        fi
        sleep 0.2
    done
}
throttle() {
    python3 tools/qmp.py "127.0.0.1:$((port + 4))" block_set_io_throttle \
        "{\"device\":\"data\",\"bps\":$1,\"bps_rd\":0,\"bps_wr\":0,\"iops\":0,\"iops_rd\":0,\"iops_wr\":0}" >/dev/null
}
for bus in ${DISK_CANCEL_BUS:-blk scsi}; do
    log=$work/$bus.log
    truncate -s 64M "$work/$bus.img"
    FIRMWARE=bios MACHINE=q35 DATA_BUS=$bus DISK='' RELEASE_DISK='' IMG=$img DATA_DISK=$work/$bus.img \
        HOST_PORT=$port QMP_PORT=$((port + 4)) timeout 240 tools/qemu.sh </dev/null >"$log" 2>&1 &
    vm=$!
    wait_log "disk-cancel: ready to stall" 90
    throttle 1
    wait_log "device reset; its disks are off" 60
    throttle 0
    wait_log "disk-cancel: done" 90
    stop
    if grep -aq "FAIL disk-cancel" "$log" || ! grep -aq "disk-cancel: AHCI passed" "$log" ||
        ! grep -aq "disk-cancel: AHCI link reset passed" "$log" ||
        ! grep -aq "disk-cancel: AHCI other disk passed" "$log" ||
        ! grep -aq "disk-cancel: AHCI short read passed" "$log" ||
        ! grep -aq "disk-cancel: AHCI short identify passed" "$log" ||
        ! grep -aq "answered 0 of 512 bytes to IDENTIFY after a link reset" "$log" ||
        [[ $(grep -ac "another disk answers after a link reset" "$log") != 1 ]] ||
        ! grep -aq "short virtio-blk read refused: $([[ $bus == blk ]] && echo true || echo false)" "$log"; then
        grep -a "disk-cancel" "$log" >&2
        exit 1
    fi
    echo "ok   disk-cancel $bus: $(grep -ao 'the batch waited.*' "$log" | tr -d '\r')"
done
