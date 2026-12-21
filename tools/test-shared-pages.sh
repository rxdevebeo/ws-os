#!/usr/bin/env bash
# Запись через MAP_SHARED в файлы тома (userland/c/shared-pages.c): сотни
# изменённых страниц одного отображения доходят до тома и через msync, и через
# munmap с fsync (AddressSpace::harvest отдаёт их файлу порциями). Между
# записью и сверкой — сброс машины.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/qemu-server.sh
mkdir -p out
work=$(mktemp -d out/test-shared-pages.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
root=$work/root
mkdir -p "$root/bin"
gcc -Wall -Wextra -Werror -O2 -static userland/c/shared-pages.c -o "$root/bin/shared-pages"
truncate -s 160M "$work/data.img"
cat >"$work/manifest.toml" <<'TOML'
volume = true

[program.shared-pages]
command = ["/bin/shared-pages"]
profile = "unrestricted"
restart = false
TOML

(
    export ROOTFS=$root MANIFEST=$work/manifest.toml MEMORY=512M SMP=${SMP:-2}
    export DISK= RELEASE_DISK= DATA_DISK=$work/data.img
    # boot СТРОКА [образ] — загрузка до строки программы, затем сброс.
    boot() {
        start_server shared-pages "${2:-}"
        for ((i = 0; i < 120; ++i)); do
            grep -q 'shared-pages\[[0-9]*\]: exited with code' "$log" && break
            kill -0 "$qemu" 2>/dev/null || fail "QEMU завершился"
            sleep 1
        done
        grep -q "shared-pages: $1" "$log" || fail "нет «$1»: $(grep -a 'shared-pages' "$log" | tail -3)"
        grep -q "EXCEPTION\|panicked" "$log" && fail "ошибка в логе ядра"
        kill -9 "$qemu"
        wait "$qemu" 2>/dev/null || true
    }
    boot written
    boot verified out/test-shared-pages.img
    echo 'ok   shared pages: запись через MAP_SHARED цела после сброса (msync и munmap)'
)
