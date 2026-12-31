#!/usr/bin/env bash
# Зеркало /data на двух NVMe в QEMU (BIOS, без OVMF): половина без отметки
# «осталась одна» читается, но не пишет до `volume accept`; с отметкой пишет
# после перезагрузки; вернувшаяся отставшая половина догоняется; две половины,
# работавшие порознь, не сливаются молча; `fsync` проходит во время `volume
# scrub`, а отказ любого диска посреди догона данных не портит.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p out
work=$(mktemp -d out/test-nvme-mirror.XXXXXX)
mkdir -p "$work/config/storage" "$work/config/ssh" "$work/root/bin"
keys=$(mktemp -d)
host_port=${NVME_MIRROR_PORT:-19660}
vm=
nbd=
stop() {
    if [[ -n $vm ]]; then
        kill "$vm" 2>/dev/null || true
        wait "$vm" 2>/dev/null || true
        vm=
    fi
}
cleanup() {
    stop
    [[ -z $nbd ]] || kill "$nbd" 2>/dev/null || true
    rm -f "$keys"/{host_ed25519,client}{,.pub} "$keys/authorized_keys"
    rmdir "$keys"
}
trap cleanup EXIT

printf '*\nWSOS-A\n1\nformat\n' >"$work/config/storage/nvme-data"
printf '*\nWSOS-B\n1\nformat\n' >"$work/config/storage/nvme-mirror"
for key in host_ed25519 client; do
    ssh-keygen -q -t ed25519 -N '' -f "$keys/$key"
done
cp "$keys/client.pub" "$keys/authorized_keys"
python3 -I tools/ssh-keys.py host-seed "$keys/host_ed25519" >"$work/config/ssh/host_ed25519"
cat >"$work/manifest.toml" <<'EOT'
volume = true

[program.check]
command = ["/bin/check"]
profile = "unrestricted"
restart = false
EOT
# Раз в секунду переписывает счётчик: «count N» — N на диске, «refused» —
# fsync вернул ошибку. Первая строка — что прочитано при запуске. На диске
# больше 180 МиБ — ещё файл в 48 МиБ: «filled» — записан, «big ok» — цел.
cat >"$work/check.c" <<'EOT'
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/statvfs.h>
#include <time.h>
#include <unistd.h>
#define WORDS (1 << 16)
#define PARTS 96
static unsigned long part[WORDS];
static void make(unsigned long x) {
    for (int i = 0; i < WORDS; i++) part[i] = x = (x + 1) * 0x5851f42d4c957f2dul;
}
static void big(void) {
    static unsigned long seen[WORDS];
    int fd = open("/data/big", O_RDWR | O_CREAT, 0600), fresh = lseek(fd, 0, SEEK_END) == 0;
    for (int i = 0; i < PARTS; i++) {
        make(i);
        long at = (long)i * sizeof part;
        if (fresh) {
            if (pwrite(fd, part, sizeof part, at) != sizeof part) { printf("mirror check: big write %d\n", errno); return; }
            continue;
        }
        int same = pread(fd, seen, sizeof seen, at) == sizeof seen;
        for (int k = 0; same && k < WORDS; k++) same = seen[k] == part[k];
        if (!same) { printf("mirror check: big DAMAGED at %d\n", i); return; }
    }
    if (!fresh) printf("mirror check: big ok\n");
    else if (fsync(fd) == 0) printf("mirror check: filled\n");
    close(fd);
}
static long now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    int count = 0;
    int fd = open("/data/count", O_RDWR | O_CREAT, 0600);
    if (fd < 0) { printf("mirror check: open %d\n", errno); return 1; }
    if (pread(fd, &count, sizeof count, 0) != sizeof count) count = 0;
    printf("mirror check: start %d\n", count);
    struct statvfs disk;
    if (statvfs("/data", &disk) == 0 && disk.f_blocks * disk.f_frsize > 180ul << 20) big();
    for (;;) {
        int next = count + 1;
        long since = now();
        ssize_t written = pwrite(fd, &next, sizeof next, 0);
        if (written == sizeof next && fsync(fd) == 0) printf("mirror check: count %d in %ld ms\n", count = next, now() - since);
        else printf("mirror check: refused %d\n", errno);
        sleep(1);
    }
}
EOT
${CC:-gcc} -O2 -static -o "$work/root/bin/check" "$work/check.c"
FIRMWARE=bios WSOS_SSH_DIR="$keys" WSOS_TEST_ROUTES=1 OUT="$work/wsos.img" ROOTFS="$work/root" \
    MANIFEST="$work/manifest.toml" SECRETS="$work/config" tools/build.sh >"$work/build.log" 2>&1 \
    || { tail -30 "$work/build.log" >&2; exit 1; }
truncate -s 160M "$work/a.img" "$work/b.img"
# Старые данные в свободной части дисков, мимо мест суперблоков (0 и 64 МиБ): их возвращает `volume trim`.
for disk in a b; do
    dd if=/dev/urandom of="$work/$disk.img" bs=1M seek=72 count=64 conv=notrunc status=none
done

# boot ИМЯ [СЕРИЙНЫЙ=ФАЙЛ]... — запуск с этими дисками; DRIVE — ещё параметры
# первого. Слова самого QEMU — в отдельный файл: об отключённом диске их тысячи,
# и в общем они рвали бы строки ядра.
boot() {
    log=$work/$1.log
    shift
    local args=() disk n=0
    for disk in "$@"; do
        n=$((n + 1))
        ((n == 1)) || local DRIVE=
        local file=${disk#*=}
        [[ $file == nbd:* ]] || file=$work/$file
        args+=(-drive "if=none,id=m$n,format=raw,discard=unmap,file=$file${DRIVE:-}" -device "nvme,drive=m$n,serial=${disk%%=*}")
    done
    FIRMWARE=bios MACHINE=q35 MEMORY=512M IMG="$work/wsos.img" HOST_PORT="$host_port" QMP_PORT=$((host_port + 4)) DISK= DATA_DISK= RELEASE_DISK= \
        tools/qemu.sh "${args[@]}" </dev/null >"$log" 2>"$log.qemu" &
    vm=$!
}
marker() {
    for ((i = 0; i < 900; i++)); do
        grep -Fq -- "$1" "$log" 2>/dev/null && return
        kill -0 "$vm" 2>/dev/null || break
        sleep .2
    done
    echo "FAIL: missing '$1' in $log" >&2
    tail -n 3 "$log.qemu" >&2
    return 1
}
absent() {
    ! grep -Fq -- "$1" "$log" || { echo "FAIL: unexpected '$1' in $log" >&2; return 1; }
}
console() {
    timeout 90 ssh -F /dev/null -p "$((host_port + 1))" -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes \
        -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@"
}
started() { sed -n 's/.*mirror check: start \([0-9]*\).*/\1/p' "$log" | head -1; }
last() { sed -n 's/.*mirror check: count \([0-9]*\).*/\1/p' "$log" | tail -1; }

boot pair WSOS-A=a.img WSOS-B=b.img
marker '2 of 2 members in sync'
marker 'mirror check: count 2'
absent 'WARNING: one mirror member'
grep -q '^the disk was told about' <<<"$(console volume trim | tee "$work/trim")" ||
    { echo "FAIL: volume trim: $(cat "$work/trim")" >&2; exit 1; }
for disk in a b; do
    size=$(($(stat -c '%b * %B' "$work/$disk.img") >> 20))
    ((size < 16)) || { echo "FAIL: $disk.img still holds $size MiB after volume trim" >&2; exit 1; }
done
grep -q 'repaired 0 blocks' <<<"$(console volume scrub | tee "$work/scrub")" ||
    { echo "FAIL: scrub after trim: $(cat "$work/scrub")" >&2; exit 1; }
stop
saved=$(last)

boot held WSOS-B=b.img
marker 'WARNING: one mirror member is missing'
marker 'mirror check: refused 5'
(($(started) >= saved)) || { echo "FAIL: /data is not readable on the held member" >&2; exit 1; }
absent 'mirror check: count'
grep -q 'writes held' <<<"$(console volume status | tee "$work/status")"
! console volume replace >"$work/replace" || { echo "FAIL: volume replace on a held member: code 0" >&2; exit 1; }
grep -q 'writes are held' "$work/replace"
grep -q 'writes are held' <<<"$(console volume trim || true)"
grep -q '^generation' <<<"$(console volume accept | tee "$work/accept")"
! grep -q 'writes held' "$work/accept"
marker 'mirror check: count'
stop

boot alone WSOS-B=b.img
marker 'mirror check: count'
absent 'WARNING: one mirror member'
stop
saved=$(last)
cp "$work/a.img" "$work/a-stale.img"
cp "$work/b.img" "$work/b-alone.img"

boot rejoin WSOS-A=a.img WSOS-B=b.img
marker '2 of 2 members in sync'
marker 'mirror check: count'
(($(started) >= saved)) || { echo "FAIL: the stale member won" >&2; exit 1; }
stop

# Новейшее состояние половины испорчено, а её суперблок цел и поколение то же:
# она догоняет с начала, и испорченный блок возвращается.
damage() { # damage ОБРАЗ — портит запись журнала новейшего поколения
    python3 -I - "$1" <<'EOF'
import struct, sys
with open(sys.argv[1], "r+b") as f:
    best = (0, 0)
    for place in (0, 1, 16384, 16385):
        f.seek(place * 4096)
        b = f.read(4096)
        if b[:8] == b"WSOSST01":
            best = max(best, struct.unpack_from("<Q", b, 16) + struct.unpack_from("<Q", b, 32))
    assert best[1], "no superblock"
    f.seek(best[1] * 4096)
    f.write(b"\xff" * 4096)
EOF
}
damage "$work/b.img"
boot damaged WSOS-A=a.img WSOS-B=b.img
# Четвёртый короткий запуск подряд: без сброса счётчика программы ждали бы минуту,
# а в следующем — пять.
marker 'ssh: listening on port'
console boot clear >/dev/null
marker 'the mirror member has caught up'
marker 'mirror check: count'
grep -q 'repaired 0 blocks' <<<"$(console volume scrub | tee "$work/scrub-damaged")" ||
    { echo "FAIL: scrub after a damaged member: $(cat "$work/scrub-damaged")" >&2; exit 1; }
stop
saved=$(last)
boot held-b WSOS-B=b.img
marker 'mirror check: refused 5'
(($(started) >= saved)) || { echo "FAIL: the rebuilt member lost commits" >&2; exit 1; }
stop

# Догнанная пара снова равноправна: ни одна половина не пишет в одиночку.
boot held-a WSOS-A=a.img
marker 'mirror check: refused 5'
(($(started) >= saved)) || { echo "FAIL: the rebuilt member is stale" >&2; exit 1; }
stop

# Решение владельца не записалось: записи по-прежнему ждут его, повтор удаётся.
python3 -I tools/nbd-faults.py $((host_port + 30)) "$work/a-stale.img" "$work/a-stale.faults" >"$work/nbd.log" 2>&1 &
nbd=$!
for _ in {1..300}; do grep -q "nbd-faults: ready" "$work/nbd.log" && break; sleep .1; done
grep -q "nbd-faults: ready" "$work/nbd.log" || { echo "FAIL nvme-mirror: nbd-faults: $(tail -n1 "$work/nbd.log")" >&2; exit 1; }
boot fork WSOS-A=nbd://127.0.0.1:$((host_port + 30))
marker 'mirror check: refused 5'
echo write >"$work/a-stale.faults"
! console volume accept >"$work/accept-failed" || { echo "FAIL: volume accept on a failing disk: code 0" >&2; exit 1; }
: >"$work/a-stale.faults"
grep -q 'writes held' <<<"$(console volume status | tee "$work/status")" ||
    { echo "FAIL: a failed volume accept let writes go: $(cat "$work/status")" >&2; exit 1; }
absent 'mirror check: count'
console volume accept >/dev/null
marker 'mirror check: count'
stop
kill "$nbd"
wait "$nbd" 2>/dev/null || true
nbd=
sha256sum "$work/a-stale.img" "$work/b-alone.img" >"$work/before"
boot both WSOS-A=a-stale.img WSOS-B=b-alone.img
marker 'both mirror members went on alone'
marker 'recovery mode: volume = true, but the data volume is not mounted'
stop
sha256sum --status -c "$work/before" || { echo "FAIL: a forked member was written" >&2; exit 1; }
echo "ok   NVMe mirror: held, accepted, alone, rejoined, damaged, forked"

# --- fsync во время проверки ---
qmp() { python3 -I tools/qmp.py "127.0.0.1:$((host_port + 4))" "$@"; }
# Диск, который читает 4 МиБ/с: проверка и догон идут десятки секунд.
slow=4194304
truncate -s 200M "$work/c.img" "$work/d.img" "$work/e.img" "$work/f.img"
boot scrub WSOS-A=c.img WSOS-B=d.img
marker 'mirror check: filled'
marker '2 of 2 members in sync'
marker 'mirror check: count 2'
for d in m1 m2; do
    qmp block_set_io_throttle "{\"device\": \"$d\", \"bps\": 0, \"bps_rd\": $slow, \"bps_wr\": 0, \"iops\": 0, \"iops_rd\": 0, \"iops_wr\": 0}" >/dev/null
done
before=$(last)
since=$SECONDS
grep -q 'repaired 0 blocks' <<<"$(console volume scrub | tee "$work/scrub-slow")" ||
    { echo "FAIL: slow scrub: $(cat "$work/scrub-slow")" >&2; exit 1; }
took=$((SECONDS - since))
done=$(($(last) - before))
worst=$(sed -n 's/.*mirror check: count \([0-9]*\) in \([0-9]*\) ms.*/\1 \2/p' "$log" |
    awk -v from="$before" '$1 > from && $2 > w { w = $2 } END { print w + 0 }')
((took >= 10)) || { echo "FAIL: the scrub took only ${took} s: nothing to compare" >&2; exit 1; }
((done * 3 >= took && worst * 4 <= took * 1000)) ||
    { echo "FAIL: ${done} commits in ${took} s of scrub, the longest ${worst} ms" >&2; exit 1; }
stop
echo "ok   NVMe mirror: ${done} commits during ${took} s of scrub, the longest ${worst} ms"

# --- отказ диска посреди догона ---
# Частые перезапуски не должны задерживать программы: догон кончился бы раньше.
# held — диск один, записи придержаны: новый счётчик не сохранить, и команда — отказ.
calm() {
    local rc=0
    marker 'ssh: listening on port'
    console boot clear >"$work/clear" || rc=$?
    [[ $rc == "$([[ ${1:-} == held ]] && echo 1 || echo 0)" ]] ||
        { echo "FAIL: boot clear ${1:-}: code $rc: $(cat "$work/clear")" >&2; exit 1; }
}
# lose ИМЯ ПУСТОЙ УСТРОЙСТВО: догон на пустой диск, посреди него отказ. Диск
# из целой пары сначала должен узнать от оператора, что он один.
lose() {
    boot "$1-solo" WSOS-A=c.img
    calm held
    marker 'mirror check: refused'
    console volume accept >/dev/null
    calm
    marker 'mirror check: count'
    stop
    DRIVE=",throttling.bps-read=$((slow / 2))" boot "$1" WSOS-A=c.img "WSOS-B=$2"
    calm
    marker 'mirror check: count'
    grep -q 'catching up' <<<"$(console volume status | tee "$work/status")" ||
        { echo "FAIL: the rebuild is over too early: $(cat "$work/status")" >&2; exit 1; }
    qmp human-monitor-command "{\"command-line\": \"drive_del $3\"}" >/dev/null
    marker 'mirror synchronization stopped'
}
# again ИМЯ ПУСТОЙ — оба диска снова здесь: догон с начала, затем каждый цел.
again() {
    boot "$1" WSOS-A=c.img "WSOS-B=$2"
    calm
    marker 'the mirror member has caught up'
    marker 'mirror check: big ok'
    marker 'mirror check: count'
    (($(started) >= saved)) || { echo "FAIL: $1 lost commits" >&2; exit 1; }
    stop
    saved=$(last)
    boot "$1-peer" "WSOS-B=$2"
    calm held
    marker 'mirror check: big ok'
    marker 'mirror check: refused 5'
    (($(started) >= saved)) || { echo "FAIL: the rebuilt member of $1 is stale" >&2; exit 1; }
    stop
}
lose lose-target e.img m2
seen=$(last)
marker "mirror check: count $((seen + 3)) "
absent 'mirror check: refused'
stop
saved=$(last)
again back-target e.img

lose lose-source f.img m1
marker 'mirror check: refused 5'
stop
saved=$(last)
again back-source f.img
echo "ok   NVMe mirror: a failed disk in the middle of a rebuild ($work)"
