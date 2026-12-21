#!/usr/bin/env bash
# Таблицы страниц — из бюджета memory_mib (аудит 2026-12-16, H6): программа
# userland/c/page-tables.c касается байта через каждые 2 МиБ области в
# 32 ГиБ и отдаёт страницу; ядро отказывает, когда кадры таблиц выбирают
# 16 МиБ бюджета, а не когда кончается память машины.
# До того — munmap и переезд mremap на новых местах: таблицы возвращаются.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/qemu-server.sh
mkdir -p out
work=$(mktemp -d out/test-page-tables.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
root=$work/root
mkdir -p "$root/bin"
gcc -Wall -Wextra -Werror -O2 -static userland/c/page-tables.c -o "$root/bin/page-tables"
cat >"$work/manifest.toml" <<'TOML'
[program.page-tables]
command = ["/bin/page-tables"]
profile = "unrestricted"
memory_mib = 16
restart = false
TOML

(
    export ROOTFS=$root MANIFEST=$work/manifest.toml MEMORY=512M SMP=1
    export DISK= DATA_DISK= RELEASE_DISK=
    start_server page-tables
    for ((i = 0; i < 120; ++i)); do
        grep -q 'page-tables\[[0-9]*\]: exited with code' "$log" && break
        kill -0 "$qemu" 2>/dev/null || fail "QEMU завершился"
        sleep 1
    done
    grep -ao 'page-tables: .*' "$log" || true
    grep -q 'page-tables\[[0-9]*\]: exited with code 0' "$log" ||
        fail "таблицы страниц не в бюджете: $(grep -a 'page-tables' "$log" | tail -3)"
    curl --silent --fail --max-time 5 "$url/healthz" >/dev/null || fail "/healthz после отказа"
    [[ $(metric user_memory_denied) =~ ^[1-9][0-9]*$ ]] || fail "отказ не в user_memory_denied"
    grep -q "EXCEPTION\|panicked" "$log" && fail "ошибка в логе ядра"
    echo 'ok   page tables: кадры таблиц — из бюджета memory_mib, память машины цела'
)
