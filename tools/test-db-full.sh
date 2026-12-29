#!/usr/bin/env bash
# Полное хранилище /db: что запись приняла, fsync сохраняет; места нет — отказ
# приходит в самой записи, а не при фиксации, и соседка этого не замечает
# (userland/c/db-full.c).
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/qemu-server.sh
mkdir -p out
work=$(mktemp -d out/test-db-full.XXXXXX)
root=$work/root
mkdir -p "$root/bin"
gcc -Wall -Wextra -Werror -O2 -static userland/c/db-full.c -o "$root/bin/db-full"
truncate -s "${DISK_MIB:-256}M" "$work/db.img"
cat >"$work/manifest.toml" <<'TOML'
[program.big]
command = ["/bin/db-full", "big"]
profile = "unrestricted"
db = true
db_mib = 4000
restart = false

[program.small]
command = ["/bin/db-full", "small"]
profile = "unrestricted"
db = true
restart = false
TOML
export PROFILE=${PROFILE:-release} ROOTFS=$root MANIFEST=$work/manifest.toml MEMORY=${MEMORY:-1G} SMP=${SMP:-1}
export DISK= RELEASE_DISK= DATA_DISK= FILES_DISK=$work/db.img TIMEOUT=${TIMEOUT:-600}
start_server db-full
said() { tr -d '\r' <"$log" | sed -n "s/.*$1\[[0-9]*\]: //p"; }
for ((i = 0; i < 400; i++)); do
    ! said big | grep -q '^done' || ! said small | grep -q '^done' || break
    log_lacks_now 'panicked\|EXCEPTION' || fail "ядро: $(grep -a -m1 'panicked\|EXCEPTION' "$log")"
    sleep 1
done
said big | grep -v 'syscalls\|heap\|of them' | sed 's/^/     big: /'
said small | grep '^done\|^FAIL' | sed 's/^/     small: /'
said big | grep -q '^done big, 0 failed' || fail "big: $(said big | grep -m3 'FAIL\|done')"
said small | grep -q '^done small, [0-9]* rounds, 0 refused, 0 failed' || fail "small: $(said small | grep -m3 'FAIL\|done')"
echo "ok   полный /db: отказ — в записи, fsync сохраняет всё принятое, соседка пишет"
rm -rf -- "$work"
