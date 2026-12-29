#!/usr/bin/env bash
# Очередь петли, которую заполняет одна программа (userland/c/loop-crowd.c):
# сотни её соединений пишут без остановки. Кадры TCP не теряются (tx_dropped),
# сокеты ждут места по очереди, и соседка не ждёт повторной передачи.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/qemu-server.sh
mkdir -p out
work=$(mktemp -d out/test-loop-crowd.XXXXXX)
root=$work/root
mkdir -p "$root/bin"
gcc -Wall -Wextra -Werror -O2 -static userland/c/loop-crowd.c -o "$root/bin/loop-crowd"
cat >"$work/manifest.toml" <<'TOML'
[program.base]
command = ["/bin/loop-crowd", "base"]
profile = "unrestricted"
listen = ["7000", "7001"]
kernel_heap_kib = 131072

[program.hog]
command = ["/bin/loop-crowd", "hog", "40"]
profile = "unrestricted"
outbound = ["127.0.0.1:7000"]
kernel_heap_kib = 131072
restart = false

[program.calm]
command = ["/bin/loop-crowd", "calm", "20"]
profile = "unrestricted"
outbound = ["127.0.0.1:7001"]
restart = false
TOML
export PROFILE=${PROFILE:-release} ROOTFS=$root MANIFEST=$work/manifest.toml MEMORY=${MEMORY:-3G} SMP=${SMP:-2}
export DISK= RELEASE_DISK= DATA_DISK= FILES_DISK= TIMEOUT=${TIMEOUT:-300}
start_server loop-crowd
said() { tr -d '\r' <"$log" | sed -n "s/.*$1\[[0-9]*\]: //p"; }
for ((i = 0; i < 150; i++)); do
    ! said calm | grep -q '^calm\|^FAIL' || break
    log_lacks_now 'panicked\|EXCEPTION' || fail "ядро: $(grep -a -m1 'panicked\|EXCEPTION' "$log")"
    sleep 1
done
said hog | grep -q '^connected' || fail "hog: $(said hog | tail -3)"
result=$(said calm | grep '^calm') || fail "calm: $(said calm | tail -3)"
dropped=$(metric tx_dropped) full=$(metric loop_full)
((dropped == 0)) || fail "потеряно кадров: $dropped; $result"
((${full:-0} > 0)) || fail "очередь петли не заполнялась: проверять нечего; $result"
echo "ok   толпа соединений на петле: $result; ожиданий места $full, потерь нет"
rm -rf -- "$work"
