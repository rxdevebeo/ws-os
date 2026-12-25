#!/usr/bin/env bash
# Сравнивает контракт Linux ABI у одного бинарника на хосте и в WS-OS.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/qemu-server.sh
mkdir -p out
work=$(mktemp -d out/test-abi.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
root=$work/root
mkdir -p "$root/bin" "$root/etc" "$root/lib/x86_64-linux-gnu" "$root/lib64"
# Empty image files for the flock check (abi-contract image_locks).
: >"$root/etc/abi-empty-a"
: >"$root/etc/abi-empty-b"
gcc -Wall -Wextra -Werror -O2 -fPIE -pie userland/c/abi-contract.c -o "$root/bin/abi-contract" -ldl
"$root/bin/abi-contract" one "two words" >out/test-abi-linux.log
elf_flags=(-Wall -Wextra -Werror -O2 -nostdlib -fno-stack-protector)
gcc "${elf_flags[@]}" -static -no-pie userland/c/elf-contract.c -o "$root/bin/elf-exec"
gcc "${elf_flags[@]}" -fPIE -static-pie userland/c/elf-contract.c -o "$root/bin/elf-pie"
"$root/bin/elf-exec" >"$work/elf-native.log"
# A PIE with no interpreter or startup runtime must exercise kernel relocation.
LC_ALL=C readelf -h -lW -rW "$root/bin/elf-pie" >"$work/elf-pie.layout"
if ! grep -Eq 'Type:[[:space:]]+DYN' "$work/elf-pie.layout" ||
    grep -qw INTERP "$work/elf-pie.layout" ||
    [[ $(grep -cw R_X86_64_RELATIVE "$work/elf-pie.layout") -lt 2 ]]; then
    echo 'ELF fixture must be static PIE with at least two RELATIVE relocations' >&2
    exit 1
fi
cp -L /lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 /lib/x86_64-linux-gnu/libc.so.6 "$root/lib/x86_64-linux-gnu/"
ln -s /lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 "$root/lib64/ld-linux-x86-64.so.2"
cat >"$work/manifest.toml" <<'EOF'
[program.abi-contract]
command = ["/bin/abi-contract", "one", "two words"]
profile = "unrestricted"
restart = false

[program.memory-budget]
command = ["/bin/abi-contract", "--memory-budget"]
profile = "unrestricted"
memory_mib = 16
restart = false

[program.elf-exec]
command = ["/bin/elf-exec"]
profile = "unrestricted"
restart = false

[program.elf-pie]
command = ["/bin/elf-pie"]
profile = "unrestricted"
restart = false

[program.exits-once]
command = ["/bin/elf-exec"]
profile = "unrestricted"

[program.exits-again]
command = ["/bin/elf-exec"]
profile = "unrestricted"
restart_always = true
EOF
(
    # Два ядра: запреты планировщика (mremap с переносом) без второго не работают.
    # Номера процессов и потоков — у самого оборота: весь контракт идёт через него.
    export WSOS_NEXT_PID=$(((1 << 30) - 4))
    export ROOTFS=$root MANIFEST=$work/manifest.toml SMP=${SMP:-2}
    start_server abi
    for ((i = 0; i < 45; ++i)); do
        if grep -aq 'abi-contract\[[0-9]*\]: exited with code' "$log" &&
            grep -aq 'memory-budget\[[0-9]*\]: exited with code' "$log" &&
            grep -aq 'elf-exec\[[0-9]*\]: exited with code' "$log" &&
            grep -aq 'elf-pie\[[0-9]*\]: exited with code' "$log"; then
            break
        fi
        kill -0 "$qemu" 2>/dev/null || fail "QEMU завершился"
        sleep 1
    done
    log_has 'abi-contract\[[0-9]*\]: exited with code 0' || fail "контракт ABI не прошёл"
    tr -d '\r' <"$log" | sed -n 's/.*abi-contract\[[0-9]*\]: \(ABI .*\)$/\1/p' >out/test-abi-wsos.log
    diff -u out/test-abi-linux.log out/test-abi-wsos.log || fail "результаты Linux и WS-OS различаются"
    echo 'ok   abi: результаты Linux и WS-OS совпали'
    for program in elf-exec elf-pie; do
        log_has "$program\[[0-9]*\]: exited with code 0" ||
            fail "$program не прошёл проверку загрузки"
        tr -d '\r' <"$log" | sed -n "s/.*$program\[[0-9]*\]: \(ELF .*\)$/\1/p" >"$work/$program.log"
        diff -u "$work/elf-native.log" "$work/$program.log" ||
            fail "$program отличается от статического ELF на Linux"
    done
    ids=$(tr -d '\r' <"$log" | sed -n 's/.*: [a-z-]*\[\([0-9]*\)\]: exited with code.*/\1/p')
    awk '$1 >= 2 ^ 30 || $1 < 1 { bad = 1 } $1 > 2 ^ 29 { high = 1 } $1 >= 300 && $1 < 2 ^ 20 { low = 1 }
        END { exit bad || !high || !low }' <<<"$ids" || fail "номера процессов у оборота: $ids"
    echo 'ok   номера процессов и потоков проходят оборот'
    # Код 0: по умолчанию — конец, с restart_always — новый запуск.
    exits() { grep -ac "$1\[[0-9]*\]: exited with code 0" "$log" || true; }
    for ((i = 0; i < 20 && $(exits exits-again) < 2; ++i)); do sleep 1; done
    (($(exits exits-again) >= 2)) || fail "restart_always не поднял программу после кода 0"
    [[ $(exits exits-once) == 1 ]] || fail "программа с кодом 0 запущена снова без restart_always"
    log_has 'exits-once: stopped with code 0; ssh HOST start exits-once starts it (restart_always' ||
        fail "нет подсказки о restart_always"
    echo 'ok   restart: код 0 — конец, с restart_always — новый запуск'
    echo 'ok   ELF: PT_LOAD, BSS и RELATIVE без интерпретатора'
    log_has 'memory-budget\[[0-9]*\]: memory budget: reused 10 MiB in three rounds' ||
        fail "повторное выделение после munmap"
    log_has 'memory-budget\[[0-9]*\]: memory budget: clone and close_range refuse' ||
        fail "clone или close_range сделали не то, о чём просили"
    log_has 'memory-budget\[[0-9]*\]: memory budget: MADV_FREE gives pages back' ||
        fail "MADV_FREE не вернул память"
    log_has 'memory-budget\[[0-9]*\]: memory budget: mmap and brk over the budget are ENOMEM' ||
        fail "mmap и brk сверх бюджета — не ENOMEM"
    log_has 'user: memory budget of 16 MiB is used up' ||
        fail "лимит памяти процесса не сработал"
    log_has 'memory-budget\[[0-9]*\]: killed by signal 9 (SIGKILL): out of memory, 1[56] MiB used of 16 MiB; exception 14: page fault at ' ||
        fail "процесс не завершился по SIGKILL при обращении к странице сверх лимита"
    [[ $(metric user_oom_kills) == 1 ]] || fail "user_oom_kills = $(metric user_oom_kills)"
    curl --silent --fail --max-time 5 "$url/healthz" >/dev/null ||
        fail "/healthz после исчерпания бюджета"
    # Отказы: mmap, brk и страница при обращении.
    [[ $(metric user_memory_denied) == 3 && $(program_pages) == 0 ]] ||
        fail "отказы в памяти: $(metric user_memory_denied) вместо 3, страниц программ после их конца: $(program_pages)"
    echo 'ok   memory budget: повторное выделение, ENOMEM у mmap и brk сверх 16 МиБ, SIGKILL при обращении, освобождение страниц'
)

# Питание пропадает сразу после записи с O_DSYNC: раньше плановой фиксации тома.
cat >"$work/dsync.toml" <<'EOF'
volume = true

[program.dsync]
command = ["/bin/abi-contract", "--dsync"]
profile = "unrestricted"
EOF
(
    truncate -s 128M "$work/data.img"
    export ROOTFS=$root MANIFEST=$work/dsync.toml DATA_DISK=$work/data.img
    for want in written kept; do
        start_server "abi-dsync-$want"
        for ((i = 0; i < 600; ++i)); do
            ! grep -aq 'DSYNC' "$log" || break
            kill -0 "$qemu" 2>/dev/null || fail "QEMU завершился"
            sleep .1
        done
        kill -9 "$qemu"
        wait "$qemu" 2>/dev/null || true
        grep -aq "DSYNC $want" "$log" || fail "O_DSYNC и обрыв питания, ждали $want: $(grep -a DSYNC "$log")"
    done
    echo 'ok   O_DSYNC: запись пережила обрыв питания'
)
