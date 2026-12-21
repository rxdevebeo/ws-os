#!/usr/bin/env bash
# Проверка назначения диска, fsync из приложения и повторного монтирования.
# Для готового ядра задать NVME_TEST_KERNEL и NVME_TEST_IMAGE_TOOL вместе.
# Для --recover-shared готовое ядро должно включать фичу nvme-timeout-test.
# NVME_TEST_RECOVERY=1 — задержать запись через QMP и проверить повторный fsync.
# --recover-shared — однократный тайм-аут в тестовом ядре на общей очереди.
# NVME_IOQPAIRS=1 — контроллер с одной парой очередей: /data и выпуски делят её
# (как три роли на двух очередях тома EBS); вместе с NVME_TEST_RECOVERY=1 —
# восстановление общей очереди.
set -euo pipefail
cd "$(dirname "$0")/.."
inject_timeout=0
features=
case "${1:-}" in
    "") ;;
    --recover-shared)
        NVME_TEST_RECOVERY=1
        inject_timeout=1
        export NVME_IOQPAIRS=1
        ;;
    *) echo "usage: $0 [--recover-shared]" >&2; exit 2 ;;
esac

mkdir -p out
work=$(mktemp -d out/test-nvme-volume.XXXXXX)
mkdir -p "$work/root/bin" "$work/config/storage"
cat >"$work/manifest.toml" <<'EOF'
volume = true

[program.check]
command = ["/bin/check"]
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

__attribute__((noreturn)) static void done(const char *message, long size, long status) {
    call(1, 1, (long)message, size);
    call(60, status, 0, 0);
    __builtin_unreachable();
}
#define DONE(message, status) done(message, sizeof(message) - 1, status)

#ifdef NVME_RECOVERY
#define LOG(message) call(1, 1, (long)(message), sizeof(message) - 1)
static void sleep_ms(long milliseconds) {
    long duration[2] = {milliseconds / 1000, milliseconds % 1000 * 1000000};
    call(35, (long)duration, 0, 0);
}
#endif

void _start(void) {
    const char path[] = "/data/nvme-check";
    const char contents[] = "WS-OS NVMe fsync\n";
    char readback[sizeof(contents)];
    long fd = call(2, (long)path, 0, 0);
    if (fd >= 0) {
        if (call(0, fd, (long)readback, sizeof(readback)) != sizeof(contents))
            DONE("nvme test: read failed\n", 1);
        for (unsigned i = 0; i < sizeof(contents); ++i)
            if (readback[i] != contents[i])
                DONE("nvme test: content mismatch\n", 1);
        DONE("nvme test: restored\n", 0);
    }
    if (fd != -2)
        DONE("nvme test: open failed\n", 1);
    fd = call(2, (long)path, 65, 0600);
    if (fd < 0 || call(1, fd, (long)contents, sizeof(contents)) != sizeof(contents))
        DONE("nvme test: write failed\n", 1);
#ifdef NVME_RECOVERY
#ifndef NVME_INJECTED_TIMEOUT
    LOG("nvme test: ready to stall\n");
    sleep_ms(3000);
    /* Создание файла уже зафиксировано фоном: диску нужна новая запись. */
    if (call(8, fd, 0, 0) != 0 || call(1, fd, (long)contents, sizeof(contents)) != sizeof(contents))
        DONE("nvme test: rewrite failed\n", 1);
#endif
    LOG("nvme test: entering fsync\n");
    if (call(74, fd, 0, 0) != -5)
        DONE("nvme test: expected EIO from fsync\n", 1);
    LOG("nvme test: fsync returned EIO\n");
    for (int attempt = 0; attempt < 100; ++attempt) {
        sleep_ms(250);
        if (call(74, fd, 0, 0) == 0)
            DONE("nvme test: fsync recovered\n", 0);
    }
    DONE("nvme test: recovery failed\n", 1);
#else
    if (call(74, fd, 0, 0) != 0)
        DONE("nvme test: fsync failed\n", 1);
    DONE("nvme test: fsync ok\n", 0);
#endif
}
EOF
recovery_flags=()
[[ ${NVME_TEST_RECOVERY:-0} == 1 ]] && recovery_flags=(-DNVME_RECOVERY)
[[ $inject_timeout == 1 ]] && recovery_flags+=(-DNVME_INJECTED_TIMEOUT)
${CC:-cc} -Os -fno-builtin -fno-stack-protector -nostdlib -static -no-pie "${recovery_flags[@]}" \
    -o "$work/root/bin/check" "$work/check.c"

build() {
    local name=$1 serial=$2 mode=$3
    local release_nsid=${4:-}
    local config=()
    if [[ -n $serial ]]; then
        # /data — по серийному номеру на любом адресе (`*`, как на EC2;
        # DATA_ADDR — явный адрес), выпуски — по адресу.
        printf '%s\n%s\n1\n%s\n' "${DATA_ADDR:-*}" "$serial" "$mode" >"$work/config/storage/nvme-data"
        if [[ -n $release_nsid ]]; then
            printf '00:09.0\n%s\n%s\n%s\n' "$serial" "$release_nsid" "$mode" >"$work/config/storage/nvme-releases"
        fi
        config=(--secrets "$work/config")
    fi
    if [[ -n ${NVME_TEST_KERNEL:-} ]]; then
        python3 tools/bundle.py "$work/$name.ramdisk" --rootfs "$work/root" \
            --manifest "$work/manifest.toml" "${config[@]}" >/dev/null
        "${NVME_TEST_IMAGE_TOOL:?set NVME_TEST_IMAGE_TOOL}" --bios \
            "$NVME_TEST_KERNEL" "$work/$name.img" "$work/$name.ramdisk"
    else
        FIRMWARE=bios FEATURES="$features" OUT="$work/$name.img" ROOTFS="$work/root" MANIFEST="$work/manifest.toml" \
            SECRETS="${config[1]-}" tools/build.sh >/dev/null
    fi
}

vm=
stop() {
    if [[ -n $vm ]]; then
        kill "$vm" 2>/dev/null || true
        wait "$vm" 2>/dev/null || true
        vm=
    fi
}
trap stop EXIT

start_vm() {
    local name=$1 image=$2 bus=${3:-nvme} disk="$work/data.img"
    local args=()
    if [[ $bus == nvme ]]; then
        args=(-drive "if=none,id=other,format=raw,file=$work/other.img"
            -device nvme-ns,bus=nvme0,drive=other,nsid=2)
    else
        disk="$work/$bus.img"
        truncate -s 160M "$disk"
    fi
    FIRMWARE=bios MACHINE=q35 DATA_BUS=$bus NVME_LBA="${NVME_LBA:-4096}" DISK= RELEASE_DISK= \
        IMG="$work/$image.img" DATA_DISK="$disk" NETDEV="${test_net-user,id=n0}" \
        timeout "${TIMEOUT:-60}" tools/qemu.sh "${args[@]}" \
        </dev/null >"$work/$name.log" 2>&1 &
    vm=$!
}

wait_log() {
    local name=$1 needle=$2
    until [[ -f $work/$name.log ]] && grep -Fq -- "$needle" "$work/$name.log"; do
        if ! kill -0 "$vm" 2>/dev/null || grep -Eq 'check\[[0-9]+\]: exited with code [1-9]' "$work/$name.log" 2>/dev/null; then
            echo "FAIL NVMe volume: missing '$needle' in $work/$name.log" >&2
            exit 1
        fi
        sleep 0.2
    done
}

boot() {
    start_vm "$1" "${3:-$1}" "${4:-nvme}"
    wait_log "$1" "$2"
    stop
}

truncate -s 160M "$work/data.img" "$work/other.img"
sha256sum "$work/data.img" "$work/other.img" >"$work/blank"
if [[ ${NVME_TEST_RECOVERY:-0} == 1 ]]; then
    host_port=${NVME_TEST_RECOVERY_PORT:-18780}
    qmp_port=$((host_port + 4))
    throttle() {
        python3 tools/qmp.py "127.0.0.1:$qmp_port" block_set_io_throttle \
            "{\"device\":\"data\",\"bps\":0,\"bps_rd\":0,\"bps_wr\":$1,\"iops\":0,\"iops_rd\":0,\"iops_wr\":0}" >/dev/null
    }
    # Выбираем обе очереди на одном контроллере. Без ключа выпусков
    # ядро не пишет во второй namespace, его образ сверяем целиком.
    timeout_message='command timeout; controller offline'
    if [[ $inject_timeout == 1 ]]; then
        features=nvme-timeout-test
        printf 'inject once\n' >"$work/config/storage/nvme-timeout-test"
        timeout_message='command timeout (test injection); controller offline'
    fi
    build recovery WSOS-DATA format 2
    HOST_PORT=$host_port QMP_PORT=$qmp_port test_net= start_vm stalled recovery
    # NVME_IOQPAIRS=1: контроллер даёт одну очередь, выпуски делят её с /data.
    if [[ ${NVME_IOQPAIRS:-} == 1 ]]; then
        wait_log stalled 'ns 2: I/O queue 1 (shared)'
    else
        wait_log stalled 'ns 2: I/O queue 2'
    fi
    if [[ $inject_timeout != 1 ]]; then
        wait_log stalled 'nvme test: ready to stall'
        throttle 1
    fi
    wait_log stalled 'nvme test: entering fsync'
    curl -fsS --max-time 1.5 "http://127.0.0.1:$host_port/healthz" >/dev/null
    wait_log stalled "$timeout_message"
    wait_log stalled 'nvme test: fsync returned EIO'
    # Контроллер «останавливается» через секунду после сброса: ошибку, а с ней
    # и буферы, программа получает только после остановки.
    if [[ $inject_timeout == 1 ]]; then
        first=$(grep -aom1 'buffers released\|fsync returned EIO' "$work/stalled.log")
        if [[ $first != 'buffers released' ]]; then
            echo "FAIL NVMe volume: buffers were released before the controller stopped ($work/stalled.log)" >&2
            exit 1
        fi
    fi
    curl -fsS --max-time 1.5 "http://127.0.0.1:$host_port/healthz" >/dev/null
    [[ $inject_timeout == 1 ]] || throttle 0
    wait_log stalled 'controller reinitialized'
    wait_log stalled 'nvme test: fsync recovered'
    stop
    boot restored 'nvme test: restored' recovery
    grep -F 'other.img' "$work/blank" | sha256sum --status -c
    echo "ok   NVMe recovery ($work)"
    exit 0
fi
build duplicate WSOS-DATA format 1
boot duplicate 'NVMe namespace assigned to both /data and releases'
sha256sum --status -c "$work/blank"
rm "$work/config/storage/nvme-releases"
DATA_ADDR=00:09.0 build rejected WRONG-SERIAL format
boot rejected 'controller serial mismatch'
build rejected-any WRONG-SERIAL format
boot rejected-any 'no NVMe controller matches'
build mount WSOS-DATA mount
boot blank 'blank disk and format not enabled' mount
sha256sum --status -c "$work/blank"
build format WSOS-DATA format
boot format 'nvme test: fsync ok'
grep -Fq 'blank disk formatted' "$work/format.log"
boot restored 'nvme test: restored' mount
grep -Fq 'mounted on /data' "$work/restored.log"
grep -F 'other.img' "$work/blank" | sha256sum --status -c
build virtio '' ''
for bus in blk scsi; do
    boot "virtio-$bus" 'nvme test: fsync ok' virtio "$bus"
    grep -Fq 'blank disk formatted' "$work/virtio-$bus.log"
done
echo "ok   NVMe volume ($work)"
