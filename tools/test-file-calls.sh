#!/usr/bin/env bash
# Вызовы к файлам на ядре программы (user::fast::files): ответы — те же, что у
# CPU 0; сосед, который переименовывает и удаляет, ничего не ломает; вызовы и
# правда идут мимо CPU 0. Скорость по видам — в выводе, порога у неё нет.
#   tools/test-file-calls.sh
#   PROFILE=release SECONDS_RACE=0 tools/test-file-calls.sh   # только скорость
#   ANY_CORE=1 — не требовать, чтобы вызовы шли мимо CPU 0 (сравнение ядер)
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/qemu-server.sh
mkdir -p out
work=$(mktemp -d out/test-file-calls.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
root=$work/root
mkdir -p "$root/bin" "$root/lib/x86_64-linux-gnu" "$root/lib64" "$work/linux"
gcc -Wall -Wextra -Werror -O2 -pthread userland/c/file-calls.c -o "$root/bin/file-calls"
"$root/bin/file-calls" "$PWD/$work/linux" 1 20 >"$work/linux.log" ||
    { cat "$work/linux.log"; echo "FAIL программа не проходит на Linux" >&2; exit 1; }
cp -L /lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 /lib/x86_64-linux-gnu/libc.so.6 "$root/lib/x86_64-linux-gnu/"
ln -s /lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 "$root/lib64/ld-linux-x86-64.so.2"
cat >"$work/manifest.toml" <<E2
[program.file-calls]
command = ["/bin/file-calls", "/tmp", "${SECONDS_RACE:-10}", "${MS:-1000}"]
profile = "unrestricted"
restart = false
E2
(
    # Память — с запасом: /tmp программы — её малая доля, а запись в несколько
    # мегабайт должна поместиться.
    export ROOTFS=$root MANIFEST=$work/manifest.toml SMP=${SMP:-4} TIMEOUT=${TIMEOUT:-400} MEMORY=${MEMORY:-1G}
    start_server file-calls
    say() { tr -d '\r' <"$log" | sed -n 's/.*file-calls\[[0-9]*\]: //p'; }
    for ((i = 0; i < 300; ++i)); do
        grep -aq 'file-calls\[[0-9]*\]: exited\|panicked at' "$log" && break
        kill -0 "$qemu" 2>/dev/null || fail "QEMU завершился"
        sleep 1
    done
    say
    grep -aq 'panicked at' "$log" && fail "ядро упало: $(grep -a -m1 'panicked at' "$log")"
    log_has 'file-calls\[[0-9]*\]: exited with code 0' || fail "программа не прошла"
    if ((SMP > 1)) && [[ -z ${ANY_CORE:-} ]]; then
        own=$(say | sed -n 's/^speed threads=1 stat:.* on own core \([0-9]*\)%.*/\1/p')
        ((own >= 90)) || fail "stat на ядре программы: $own %"
    fi
    echo 'ok   файлы на ядре программы: ответы те же, гонки не вредят'
)
