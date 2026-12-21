#!/usr/bin/env bash
# Блоки по 2 МиБ в памяти программ (kernel/src/user/huge.rs) в QEMU:
# userland/c/huge-pages.c пишет в память из двух потоков, пока ядро переносит
# её в блоки, потом рвёт их. Таблицы страниц после каждого вызова сверяются с
# областями (vm-audit).
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/qemu-server.sh
mkdir -p out
work=$(mktemp -d out/test-huge-pages.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
root=$work/root
mkdir -p "$root/bin"
gcc -Wall -Wextra -Werror -O2 -static -pthread userland/c/huge-pages.c -o "$root/bin/huge-pages"
cat >"$work/manifest.toml" <<TOML
[program.huge]
command = ["/bin/huge-pages"]
profile = "unrestricted"
memory_mib = 64
restart = false
TOML
(
    export ROOTFS=$root MANIFEST=$work/manifest.toml MEMORY=512M SMP=${SMP:-3} FEATURES=vm-audit,huge-pages
    export DISK= DATA_DISK= RELEASE_DISK=
    start_server huge-pages
    for ((i = 0; i < 240; ++i)); do
        grep -aq 'huge-pages: ok\|huge-pages: FAIL\|exited with code\|killed' "$log" && break
        kill -0 "$qemu" 2>/dev/null || fail "QEMU завершился: $(tail -3 "$log")"
        sleep 1
    done
    grep -aq 'huge-pages: ok' "$log" || fail "блоки: $(grep -a 'huge-pages\|exited\|panic' "$log" | tail -3)"
    made=$(metric user_huge_collapses)
    split=$(metric user_huge_splits)
    ((made >= 12)) || fail "блоков собрано $made, ожидалось 12"
    ((split >= 6)) || fail "блоков разобрано $split, ожидалось 6"
    grep -q "EXCEPTION\|panicked" "$log" && fail "ошибка в логе ядра"
    echo "ok   huge pages: собрано $made, разобрано $split; $(grep -ao 'rounds=[0-9,]*' "$log")"
)
