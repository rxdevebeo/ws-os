#!/usr/bin/env bash
# Программа на своём пределе — рядом сосед и консоль (QEMU, SMP=1, затем SMP=4).
# По очереди: процессор (две программы сразу), память, потоки, дескрипторы, куча
# ядра, место в /data, /tmp и /db, имена в /data, работа ядра ради программы
# (запись в /db по кругу и ответы по 1 МиБ). В каждом случае:
#   - отказов у соседа и у консоли нет;
#   - самый долгий из ответов соседа (p99), его транзакция в /db и вход по SSH с
#     командой — не больше трёх одиночных и добавки на эмуляцию;
#   - нарушителю отказали не один раз — значит, отданное вернулось, — и причина
#     с ключом манифеста есть в логе;
#   - сосед не перезапускался, база цела.
# Без KVM машина изредка стоит секунду целиком: случай, который не уложился,
# измеряется снова, до трёх раз. Пороги на настоящем железе — tools/hetzner-respond.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip limits: нет $BUN"; exit 0; }
source tools/env.sh
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
source tools/qemu-server.sh
mkdir -p out
work=$(mktemp -d out/test-limits.XXXXXX)
qemu=
trap 'kill $qemu 2>/dev/null; wait $qemu 2>/dev/null || true; rm -rf -- "$work"' EXIT
cp -a "$rootfs" "$work/root"
gcc -Wall -Wextra -Werror -O2 -static -pthread userland/c/limit-hog.c -o "$work/root/bin/limit-hog"
for k in host_ed25519 client; do ssh-keygen -q -t ed25519 -N "" -C "wsos-test-$k" -f "$work/$k"; done
cp "$work/client.pub" "$work/authorized_keys"
manifest=$work/manifest.toml
{
    printf 'volume = true\ngateway_rate_per_ip = 100000\ngateway_burst_per_ip = 100000\n'
    printf '\n[program.site]\ncommand = ["/bin/bun", "/app/respond-site.js"]\nprofile = "bun"\nport = 3000\n'
    printf '\n[program.base]\ncommand = ["/bin/bun", "/app/respond-site.js"]\nprofile = "bun"\nport = 3007\nfile_locks = true\ndb = true\nenv = ["BASE=1"]\n'
    printf '\n[program.disk]\ncommand = ["/bin/bun", "/app/respond-hog.js"]\nprofile = "bun"\nport = 3001\ndb = true\nenv = ["DISKS=1", "WORKERS=1"]\n'
    hog() { printf '\n[program.%s]\ncommand = ["/bin/limit-hog"]\nprofile = "unrestricted"\nport = %s\n' "$1" "$2"; }
    hog cpu1 3002
    printf 'cpu_percent = 25\n'
    hog cpu2 3003
    printf 'cpu_percent = 25\n'
    hog small 3004
    printf 'memory_mib = 64\nthreads = 32\nfds = 64\n'
    hog heap 3005
    printf 'fds = 4096\nkernel_heap_kib = 2048\n'
    hog space 3006
    printf 'data_mib = 16\ndata_files = 256\ntmp_mib = 16\ndb = true\ndb_mib = 16\n'
} >"$manifest"
own_names "$manifest" site base disk cpu1 cpu2 small heap space
# Задержка отладочного ядра в эмуляции — это задержка его проверок.
export PROFILE=${PROFILE:-release} WSOS_RESTART=1 WSOS_SSH_DIR=$work
export ROOTFS=$work/root MANIFEST=$manifest MEMORY=3G CPU=max TIMEOUT=1500 APP_PORT=80 DATA_DISK=$work/data.img FILES_DISK=$work/db.img
for smp in ${SMPS:-1 4}; do
    export SMP=$smp
    rm -f "$DATA_DISK" "$FILES_DISK"
    truncate -s 1G "$DATA_DISK" "$FILES_DISK"
    start_server limits
    python3 -I tools/limits-probe.py "$HOST_PORT" "$work/client" "$log" "$smp" || fail "SMP=$smp"
    log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
    kill "$qemu"
    wait "$qemu" 2>/dev/null || true
    echo "ok   limits SMP=$smp"
done
