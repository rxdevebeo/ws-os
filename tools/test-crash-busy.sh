#!/usr/bin/env bash
# Отчёт о сбое ядра посреди записи на диск (kernel/src/crash.rs,
# Device::seize): сборка disk-panic-test паникует внутри драйвера сразу после
# того, как отдала устройству запись фиксации, — очередь занята прерванным
# кодом. С disk-panic-nmi-test сбой приходит CPU 0 по NMI, как с другого ядра.
# Следующая загрузка обычного ядра находит отчёт, а файл, подтверждённый
# fsync до сбоя, на месте.
#   BUSES="blk scsi nvme" — на каких дисках проверять.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
mkdir -p out
work=$(mktemp -d out/test-crash-busy.XXXXXX)
vm=
cleanup() {
    [[ -z $vm ]] || { kill "$vm" 2>/dev/null; wait "$vm" 2>/dev/null; } || true
    rm -rf -- "$work"
}
trap cleanup EXIT
fail() {
    cp "$log" out/test-crash-busy.log 2>/dev/null || true
    echo "FAIL crash-busy: $*, лог: out/test-crash-busy.log"
    exit 1
}
mkdir -p "$work/root/bin" "$work/secrets/storage"
printf '*\nWSOS-DATA\n1\nformat\n' >"$work/secrets/storage/nvme-data"
cat >"$work/manifest.toml" <<'EOT'
volume = true

[program.writer]
command = ["/bin/writer"]
profile = "unrestricted"
restart = false
EOT
cat >"$work/writer.c" <<'EOT'
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
int main(void) {
    static char block[65536];
    char text[16] = "";
    int kept = open("/data/kept", O_RDONLY);
    if (kept >= 0) {
        int ok = read(kept, text, sizeof text) == 5 && !memcmp(text, "kept\n", 5);
        puts(ok ? "writer: confirmed file is in place" : "writer: confirmed file is damaged");
        return !ok;
    }
    kept = open("/data/kept", O_WRONLY | O_CREAT, 0600);
    if (kept < 0 || write(kept, "kept\n", 5) != 5 || fsync(kept) != 0)
        return 1;
    puts("writer: writing");
    fflush(stdout);
    int fd = open("/data/flow", O_WRONLY | O_CREAT, 0600);
    for (unsigned n = 0; fd >= 0; ++n) {
        memset(block, (int)(n % 255 + 1), sizeof block);
        if (pwrite(fd, block, sizeof block, (n % 16) * sizeof block) < 0 || fsync(fd) != 0)
            return 1;
    }
    return 1;
}
EOT
${CC:-cc} -O2 -static -o "$work/root/bin/writer" "$work/writer.c"
build() { # build ИМЯ ФИЧА
    FIRMWARE=bios FEATURES=$2 OUT=$work/$1.img ROOTFS=$work/root MANIFEST=$work/manifest.toml \
        SECRETS=${secrets-} tools/build.sh >"$work/build.log" 2>&1 || { tail -20 "$work/build.log"; exit 1; }
}
start() { # start ОБРАЗ ШИНА
    log=$work/$1-$2.log
    FIRMWARE=bios MACHINE=q35 DATA_BUS=$2 NVME_LBA=4096 DISK='' RELEASE_DISK='' IMG=$work/$1.img \
        DATA_DISK=$work/data.img NETDEV=user,id=n0 timeout 180 tools/qemu.sh </dev/null >"$log" 2>&1 &
    vm=$!
}
for bus in ${BUSES:-blk scsi nvme}; do
    secrets=
    [[ $bus != nvme ]] || secrets=$work/secrets
    build plain ''
    for kind in disk-panic-test disk-panic-nmi-test; do
        build broken "$kind"
        rm -f "$work/data.img"
        truncate -s 160M "$work/data.img"
        start broken "$bus"
        # Сброс машины завершает QEMU (-no-reboot).
        wait "$vm" || fail "$bus, $kind: машина не сброшена"
        vm=
        grep -aq "writer: writing" "$log" || fail "$bus, $kind: программа не писала"
        grep -aq "$kind: deliberate" "$log" || fail "$bus, $kind: сбоя не было"
        grep -aq "crash report: disk queue busy, resetting the disk" "$log" || fail "$bus, $kind: очередь была свободна"
        grep -aq "crash report saved on the data volume" "$log" || fail "$bus, $kind: отчёт не записан"
        ! grep -aq "kernel heap .* inside interrupt vector 0x2" "$log" || fail "$bus, $kind: отчёт пользуется кучей ядра"
        start plain "$bus"
        for ((i = 0; i < 120; i++)); do
            grep -aq "writer\[[0-9]*\]: exited with code" "$log" && break
            kill -0 "$vm" 2>/dev/null || break
            sleep 1
        done
        kill "$vm" 2>/dev/null || true
        wait "$vm" 2>/dev/null || true
        vm=
        grep -aq "the previous boot ended with a kernel failure .*$kind" "$log" || fail "$bus, $kind: в отчёте нет причины"
        grep -aq "writer: confirmed file is in place" "$log" || fail "$bus, $kind: подтверждённый файл потерян"
        echo "ok   $bus, $kind: отчёт о сбое посреди записи сохранён, том цел"
    done
done
