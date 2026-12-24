#!/usr/bin/env bash
# Честный сбой питания и ошибки диска тома (этап 19; tools/nbd-power.py).
# Программа дописывает журнал с fsync и заменяет файлы через rename; стенд
# обрывает питание в случайный момент, теряя случайную часть записей, которые
# диск не сбросил. После каждой загрузки: всё подтверждённое на месте, файлы
# целы, снимок тома с прошлой загрузки читается. Затем — ошибка записи, сброса и чтения диска.
#   POWER_CUTS  сбоев подряд, по умолчанию 20; POWER_SEED — зерно (печатается)
#   DATA_BUS    blk (по умолчанию) или scsi
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/log.sh
mkdir -p out
work=$(mktemp -d out/test-power.XXXXXX)
mkdir -p "$work/config/ssh" "$work/root/bin"
keys=$(mktemp -d)
port=${HOST_PORT:-19680}
cuts=${POWER_CUTS:-20}
RANDOM=${POWER_SEED:=$RANDOM}
export DATA_BUS=${DATA_BUS:-blk}
vm=
nbd=
log=
stop() {
    for p in $vm $nbd; do
        kill -9 "$p" 2>/dev/null || true
        wait "$p" 2>/dev/null || true
    done
    vm=
    nbd=
}
cleanup() {
    stop
    rm -f "${keys:?}"/{host_ed25519,client}{,.pub} "${keys:?}/authorized_keys"
    rmdir "${keys:?}"
}
trap cleanup EXIT
fail() {
    echo "FAIL power (POWER_SEED=$POWER_SEED): $*, лог: $log" >&2
    exit 1
}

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
cat >"$work/check.c" <<'EOT'
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
/* Журнал: записи {номер, номер * K}. Файлы f0..f3: номер, длина, узор. */
#define K 0x9E3779B97F4A7C15ul
#define FILES 4
static unsigned char buf[400000], seen[400000];
static size_t size_of(unsigned long n) { return 16 + (n * 7919) % 300000; }
static void fill(unsigned long n, size_t len) {
    memcpy(buf, &n, 8);
    memcpy(buf + 8, &len, 8);
    for (size_t i = 16; i < len; i++) buf[i] = (unsigned char)((n * 31 + i * 7) ^ (i >> 9));
}
static int all(int fd, const void *data, size_t len) {
    return write(fd, data, len) == (ssize_t)len ? 0 : -1;
}
static void bad(const char *what, unsigned long at) {
    printf("power check: BROKEN %s %lu\n", what, at);
    _exit(1);
}
int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    unsigned long rec[2], n = 0, newest = 0;
    char name[32];
    int log = open("/data/log", O_RDWR | O_CREAT | O_APPEND, 0600);
    if (log < 0) bad("open", errno);
    ssize_t got;
    while ((got = read(log, rec, sizeof rec)) == sizeof rec) {
        if (rec[0] != n + 1 || rec[1] != rec[0] * K) bad("log", n + 1);
        n++;
    }
    if (got != 0) bad("log tail", n);
    for (int f = 0; f < FILES; f++) {
        snprintf(name, sizeof name, "/data/f%d", f);
        int fd = open(name, O_RDONLY);
        if (fd < 0) continue;
        size_t len = 0;
        while ((got = read(fd, seen + len, sizeof seen - len)) > 0) len += got;
        close(fd);
        unsigned long id;
        memcpy(&id, seen, 8);
        if (len < 16 || len != size_of(id)) bad("file length", f);
        fill(id, len);
        if (memcmp(buf, seen, len)) bad("file data", f);
        if (id > newest) newest = id;
    }
    printf("power check: start log %lu file %lu\n", n, newest);
    for (;;) {
        n++;
        rec[0] = n;
        rec[1] = n * K;
        off_t before = lseek(log, 0, SEEK_END);
        if (all(log, rec, sizeof rec) || fsync(log)) {
            printf("power check: refused %d\n", errno);
            if (ftruncate(log, before)) bad("truncate", errno);
            n--;
            usleep(300000);
            continue;
        }
        printf("power check: log %lu\n", n);
        size_t len = size_of(n);
        fill(n, len);
        unlink("/data/tmp");
        int fd = open("/data/tmp", O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd < 0) bad("tmp", errno);
        int failed = all(fd, buf, len) || fsync(fd);
        snprintf(name, sizeof name, "/data/f%lu", n % FILES);
        if (!failed) failed = rename("/data/tmp", name) || fsync(fd);
        close(fd);
        if (failed) printf("power check: refused file %d\n", errno);
        else printf("power check: file %lu\n", n);
    }
}
EOT
${CC:-gcc} -O2 -static -o "$work/root/bin/check" "$work/check.c"
export FIRMWARE=${FIRMWARE:-bios}
WSOS_SSH_DIR="$keys" WSOS_TEST_ROUTES=1 OUT="$work/wsos.img" ROOTFS="$work/root" \
    MANIFEST="$work/manifest.toml" SECRETS="$work/config" tools/build.sh >"$work/build.log" 2>&1 ||
    { tail -30 "$work/build.log" >&2; exit 1; }
# Маленький том: блоки прежних поколений занимаются заново сразу.
truncate -s 160M "$work/data.img"

ctl() { python3 -I tools/nbd-power.py ctl "$((port + 6))" "$@"; }
disk() {
    python3 -I tools/nbd-power.py "$work/data.img" "$((port + 5))" "$((port + 6))" >"$work/cut.json" &
    nbd=$!
    for ((i = 0; i < 50; i++)); do
        ctl stats >/dev/null 2>&1 && return
        sleep .1
    done
    echo "nbd-power не запустился" >&2
    return 1
}
boot() {
    log=$work/$1.log
    MACHINE=q35 MEMORY=512M IMG="$work/wsos.img" HOST_PORT="$port" DISK= RELEASE_DISK= \
        DATA_DISK="nbd:127.0.0.1:$((port + 5))" tools/qemu.sh </dev/null >"$log" 2>&1 &
    vm=$!
}
marker() {
    for ((i = 0; i < 900; i++)); do
        grep -aq -- "BROKEN" "$log" 2>/dev/null && fail "$(grep -a BROKEN "$log" | head -1)"
        grep -aq -- "$1" "$log" 2>/dev/null && return
        kill -0 "$vm" 2>/dev/null || break
        sleep .2
    done
    fail "нет строки '$1'"
}
console() {
    timeout 90 ssh -F /dev/null -p "$((port + 1))" -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes \
        -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@"
}
last() { sed -n "s/.*power check: $1 \([0-9][0-9]*\).*/\1/p" "$log" | tail -1; }
refused() { grep -ac 'power check: refused' "$log" || true; }
# Новейший файл в логе — не меньше $1. Не точное совпадение: после сбоя счёт
# идёт от того, что успело на диск, и может перешагнуть ждущий номер
# (подтверждено 233, а программа начала с 246 — строки 236 не будет).
file_at_least() {
    local f
    for ((i = 0; i < 900; i++)); do
        grep -aq -- "BROKEN" "$log" 2>/dev/null && fail "$(grep -a BROKEN "$log" | head -1)"
        f=$(last file)
        ((${f:-0} >= $1)) && return
        kill -0 "$vm" 2>/dev/null || break
        sleep .2
    done
    fail "нет файла с номером не меньше $1 (новейший ${f:-нет})"
}
check_start() { # подтверждённое до сбоя — на месте
    # Строка целиком, до `\r` конца строки консоли: лог дописывается, пока
    # его читают, и обрывок (`... log 118 fi`) ломал разбор чисел ниже.
    local done_line="power check: start log [0-9][0-9]* file [0-9][0-9]*"$'\r'
    marker "$done_line"
    local got n f
    got=$(grep -a -- "$done_line" "$log" | head -1)
    n=$(sed 's/.*start log \([0-9]*\) .*/\1/' <<<"$got")
    f=$(sed 's/.* file \([0-9]*\).*/\1/' <<<"$got")
    ((n >= acked_log)) || fail "журнал: $n записей, подтверждено $acked_log"
    ((f >= acked_file)) || fail "файлы: новейший $f, подтверждён $acked_file"
}
acked_log=0
acked_file=0
lost=0
kept=0
for ((cut = 1; cut <= cuts; cut++)); do
    disk
    boot "cut$cut"
    check_start
    # Счётчик аварийных загрузок: третья за час — режим восстановления.
    console boot clear >/dev/null || fail "boot clear"
    # Снимок прошлой загрузки пережил сбой и цел (суммы блоков сверяет ядро).
    if ((cut > 1)); then
        console volume get .apps/check/log keep >"$work/keep" || fail "снимок после сбоя не читается"
        (($(stat -c %s "$work/keep") == kept)) || fail "снимок изменился: $(stat -c %s "$work/keep") байт, было $kept"
        console volume drop keep >/dev/null || fail "volume drop"
    fi
    console volume snapshot keep >/dev/null || fail "volume snapshot"
    console volume get .apps/check/log keep >"$work/keep" || fail "volume get"
    kept=$(stat -c %s "$work/keep")
    file_at_least "$((acked_file + 3))"
    # Фиксация файла — до 80 записей: сбой приходится на любое её место.
    ctl cut-at "$((RANDOM % 160 + 1))" "$RANDOM" >/dev/null || fail "cut-at"
    for ((i = 0; i < 300; i++)); do
        kill -0 "$nbd" 2>/dev/null || break
        sleep .1
    done
    kill -0 "$nbd" 2>/dev/null && fail "записей на диск нет"
    n=$(sed 's/.*"lost": \([0-9]*\).*/\1/' "$work/cut.json")
    lost=$((lost + n))
    stop
    acked_log=$(last log)
    acked_file=$(last file)
done
((lost > cuts)) || fail "сбои потеряли $lost секторов: стенд ничего не проверил"
echo "ok   $cuts сбоев питания (зерно $POWER_SEED): потеряно $lost секторов без сброса, подтверждённое и снимок на месте (журнал $acked_log, файлы $acked_file)"

# Ошибки диска: fsync отказывает, программа повторяет, данные целы.
disk
boot errors
check_start
console boot clear >/dev/null || fail "boot clear"
for kind in write flush; do
    n=$(refused)
    ctl fail "$kind" 1 >/dev/null
    for ((i = 0; i < 300; i++)); do
        (($(refused) > n)) && break
        sleep .2
    done
    (($(refused) > n)) || fail "ошибка $kind диска не дошла до fsync"
    marker "power check: file $(($(last file) + 3))"
done
ctl cut "$RANDOM" >/dev/null || fail "cut"
stop
acked_log=$(last log)
acked_file=$(last file)
# Диск не читается: том не монтируется и не размечается заново.
disk
ctl fail read 1000000 >/dev/null
boot unreadable
marker 'recovery mode: volume = true, but the data volume is not mounted'
log_lacks 'blank disk formatted' || fail "нечитаемый том размечен заново"
ctl cut "$RANDOM" >/dev/null
stop
disk
boot after
check_start
echo "ok   ошибки записи, сброса и чтения диска: fsync отказал, повтор прошёл, нечитаемый том не тронут"
