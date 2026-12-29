#!/usr/bin/env bash
# Кэши ядра отдают память до отказа программе (kernel/src/reclaim.rs) в QEMU
# со 160 МиБ: программа занимает память до отказа машины. Кэш диска сайта
# (32 МиБ) к этому времени отдан, сайт читается с диска дальше. Когда память снова есть, кэш возвращается.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/qemu-server.sh
mkdir -p out
work=$(mktemp -d out/test-cache-reclaim.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/root/bin"
cat >"$work/eat.c" <<'C'
#include <stdio.h>
#include <sys/mman.h>
#include <unistd.h>
int main(void) {
    char *p = mmap(0, 1ul << 30, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (p == MAP_FAILED) return 1;
    sleep(6);
    for (unsigned long at = 0; at < 1ul << 30; at += 4096) {
        p[at] = 1;
        if (at % (8ul << 20) == 0) { printf("eat: %lu MiB\n", at >> 20); fflush(stdout); }
    }
    return 0;
}
C
gcc -Wall -Wextra -Werror -O2 -static "$work/eat.c" -o "$work/root/bin/eat"
cat >"$work/manifest.toml" <<'TOML'
[program.eat]
command = ["/bin/eat"]
profile = "unrestricted"
memory_mib = 1024
restart = false
TOML
(
    export ROOTFS=$work/root MANIFEST=$work/manifest.toml MEMORY=${MEMORY:-160M} SMP=${SMP:-2}
    export DATA_DISK= RELEASE_DISK=
    start_server cache-reclaim
    curl --silent --fail --max-time 5 --output "$work/before" "$url/" || fail "сайт не отвечает"
    for ((i = 0; i < 90; ++i)); do
        grep -aq 'eat\[[0-9]*\]: .*out of memory' "$log" && break
        kill -0 "$qemu" 2>/dev/null || fail "QEMU завершился"
        sleep 1
    done
    log_has 'eat\[[0-9]*\]: .*out of memory' || fail "программа не дошла до отказа: $(grep -a 'eat' "$log" | tail -2)"
    log_has 'the caches gave back' || fail "кэши ничего не отдали"
    freed=$(metric cache_reclaimed_bytes)
    ((freed >= 32 << 20)) || fail "отдано $freed байт, а кэш диска — 32 МиБ"
    [[ $(metric cache_capacity) == 0 ]] || fail "кэш диска остался"
    curl --silent --fail --max-time 5 --output "$work/after" "$url/" || fail "сайт не отвечает без кэша"
    cmp "$work/before" "$work/after" || fail "сайт без кэша отдаёт другое"
    # Программы больше нет: через минуту кэш занимает память снова.
    for ((i = 0; i < 100; ++i)); do
        [[ $(metric cache_capacity) == 8192 ]] && break
        sleep 1
    done
    [[ $(metric cache_capacity) == 8192 ]] || fail "кэш диска не вернулся: $(metric cache_capacity) страниц"
    curl --silent --fail --max-time 5 --output "$work/again" "$url/" || fail "сайт не отвечает с новым кэшем"
    cmp "$work/before" "$work/again" || fail "сайт с новым кэшем отдаёт другое"
    log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
    echo "ok   cache reclaim: кэши отдали $((freed >> 20)) МиБ до отказа программе, сайт читается с диска, через $i с кэш вернулся"
)
