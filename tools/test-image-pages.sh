#!/usr/bin/env bash
# Общие страницы файлов выпуска (kernel/src/user/vm.rs, IMAGE_PAGE) в QEMU:
# три процесса одной программы userland/c/image-pages.c, по 16 МиБ бюджета,
# в программе 24 МиБ данных:
#   - страницы без права записи — кадры архива, в бюджет не входят;
#   - запись (mprotect, MAP_PRIVATE с записью) — в копию: файл и соседи целы;
#   - за концом файла — нули, а не соседний файл архива;
#   - после выхода процесса учёт сходится.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/qemu-server.sh
mkdir -p out
work=$(mktemp -d out/test-image-pages.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
root=$work/root
mkdir -p "$root/bin"
python3 -I - "$work/blob" <<'PY'
import struct, sys
n = 24 * 1024 * 1024 // 8
with open(sys.argv[1], "wb") as f:
    f.write(struct.pack(f"<{n}Q", *((i * 0x9E3779B97F4A7C15) % 2**64 for i in range(n))))
PY
gcc -Wall -Wextra -Werror -O2 -static "-DBLOB=\"$work/blob\"" userland/c/image-pages.c -o "$root/bin/image-pages"
# Сосед в архиве сразу за программой: его байты не должны быть видны.
printf 'NEIGHBOUR%.0s' $(seq 2000) >"$root/bin/neighbour"
for n in one two three; do
    cat >>"$work/manifest.toml" <<TOML
[program.$n]
command = ["/bin/image-pages", "$n"]
profile = "unrestricted"
memory_mib = 16
restart = false

TOML
done
(
    export ROOTFS=$root MANIFEST=$work/manifest.toml MEMORY=512M SMP=2
    export DISK= DATA_DISK= RELEASE_DISK=
    start_server image-pages
    for ((i = 0; i < 240; ++i)); do
        (($(grep -ac 'image-pages: ok' "$log") == 3)) && break
        grep -aq 'image-pages: FAIL\|exited with code' "$log" && break
        kill -0 "$qemu" 2>/dev/null || fail "QEMU завершился"
        sleep 1
    done
    grep -ao 'image-pages: .*' "$log" || true
    (($(grep -ac 'image-pages: ok' "$log") == 3)) || fail "общие страницы: $(grep -a 'image-pages\|exited' "$log" | tail -3)"
    shared=$(metric user_image_pages)
    own=$(metric user_pages)
    ((shared >= 3 * 6144 && own < 3 * 1024)) || fail "страниц: общих $shared, своих $own"
    grep -q "EXCEPTION\|panicked" "$log" && fail "ошибка в логе ядра"
    echo "ok   image pages: общих страниц $shared, своих $own на три процесса; запись — в копию"
)
