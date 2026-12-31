#!/usr/bin/env bash
# Много потоков ждут в accept одного сокета (userland/c/accept-crowd.c):
# соединение будит один поток, скорость от их числа не зависит, а сигналы,
# которые прерывают ожидание, не теряют соединений.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/qemu-server.sh
mkdir -p out
work=$(mktemp -d out/test-accept-crowd.XXXXXX)
root=$work/root
mkdir -p "$root/bin"
gcc -Wall -Wextra -Werror -O2 -static -pthread userland/c/accept-crowd.c -o "$root/bin/accept-crowd"
cat >"$work/manifest.toml" <<'TOML'
[program.accept-crowd]
command = ["/bin/accept-crowd"]
profile = "unrestricted"
kernel_heap_kib = 65536
restart = false
TOML
export PROFILE=${PROFILE:-release} ROOTFS=$root MANIFEST=$work/manifest.toml MEMORY=${MEMORY:-1G} SMP=${SMP:-2}
export DISK= RELEASE_DISK= DATA_DISK= FILES_DISK= TIMEOUT=${TIMEOUT:-300}
start_server accept-crowd
said() { tr -d '\r' <"$log" | sed -n 's/.*accept-crowd\[[0-9]*\]: //p'; }
for ((i = 0; i < 200; i++)); do
    ! said | grep -q '^PASS\|^FAIL' || break
    log_lacks_now 'panicked\|EXCEPTION' || fail "ядро: $(grep -a -m1 'panicked\|EXCEPTION' "$log")"
    sleep 1
done
said | grep -q '^PASS' || fail "$(said | grep '^crowd\|^FAIL\|^lost' | paste -sd';')"
echo "ok   $(said | grep '^crowd\|^lost\|^burst' | paste -sd';')"
kill -9 "$qemu"
wait "$qemu" 2>/dev/null || true
rm -rf -- "$work"
