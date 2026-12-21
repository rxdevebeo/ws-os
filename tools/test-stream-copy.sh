#!/usr/bin/env bash
# Чтение и запись соединений на других ядрах (userland/c/stream-copy.c): ядро
# копирует прямо между соединением и страницами программы (user/fast.rs), и
# каждый байт должен дойти — с любых смещений, на ещё не выделенные страницы
# и мимо недоступных. Та же программа сначала идёт на Linux.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/qemu-server.sh
mkdir -p out
work=$(mktemp -d out/test-stream-copy.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
root=$work/root
mkdir -p "$root/bin"
gcc -Wall -Wextra -Werror -O2 -static -pthread userland/c/stream-copy.c -o "$root/bin/stream-copy"
"$root/bin/stream-copy" >/dev/null || { echo "FAIL stream copy: не проходит и на Linux" >&2; exit 1; }
cat >"$work/manifest.toml" <<'TOML'
[program.stream-copy]
command = ["/bin/stream-copy"]
profile = "unrestricted"
restart = false
TOML

(
    export ROOTFS=$root MANIFEST=$work/manifest.toml MEMORY=512M SMP=${SMP:-4}
    start_server stream-copy
    for ((i = 0; i < 240; ++i)); do
        grep -q 'stream-copy\[[0-9]*\]: exited with code' "$log" && break
        kill -0 "$qemu" 2>/dev/null || fail "QEMU завершился"
        sleep 1
    done
    grep -q 'stream-copy: ok' "$log" || fail "данные: $(grep -a 'stream-copy' "$log" | tail -3)"
    grep -q "EXCEPTION\|panicked" "$log" && fail "ошибка в логе ядра"
    fast=$(metric ap_syscalls)
    ((SMP == 1 || fast > 1000)) || fail "вызовы шли не на других ядрах (ap_syscalls $fast)"
    echo "ok   stream copy: socketpair и TCP, по 96 МиБ без ошибок; вызовов на других ядрах — $fast"
)
