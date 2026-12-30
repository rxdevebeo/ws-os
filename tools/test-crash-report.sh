#!/usr/bin/env bash
# Отчёт о падении процесса (kernel/src/user/crash.rs, manifests/crash.toml)
# в QEMU: userland/c/crash-fixture.c падает в известной цепочке вызовов.
#   - исключение, повтор сигнала из обработчика, abort и вызов вне профиля:
#     причина и стек в логе, адреса раскрываются addr2line в функции;
#   - сборка с rbp — вызывающие помечены как достоверные (без «?»);
#   - ps показывает последнее падение каждой программы, счёт и стек;
#     код выхода не 0 — без стека, код 0 — не падение;
#   - задание, завершённое ядром по сроку, — не падение;
#   - блокировка файла без file_locks завершает и запечатанный процесс;
#   - данных стека в отчёте нет.
set -euo pipefail
cd "$(dirname "$0")/.."
export HOST_PORT=${HOST_PORT:-18480}
source tools/qemu-server.sh
work=$(mktemp -d "${TMPDIR:-/tmp}/wsos-crash.XXXXXX")
trap 'rm -rf "$work"' EXIT
keys=$work/ssh
mkdir -p "$keys" "$work/root/bin"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
# static-pie: смещение в файле — то, что берёт addr2line.
cc=(gcc -Wall -Wextra -Werror -static-pie -O2 -g userland/c/crash-fixture.c)
"${cc[@]}" -fomit-frame-pointer -o "$work/root/bin/crash"
"${cc[@]}" -fno-omit-frame-pointer -o "$work/root/bin/frames"
export WSOS_SSH_DIR=$keys ROOTFS=$work/root MANIFEST=manifests/crash.toml MEMORY=1G TIMEOUT=300 APP_PORT=3000
start_server crash-report
trap 'kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true; rm -rf "$work"' EXIT
console() {
    timeout 120 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
for ((i = 0; i < 60; i++)); do console ps >/dev/null 2>&1 && break; sleep 1; done
[[ $(console ps) != *"last crash"* ]] || fail "падения до первого запуска"

# functions ФАЙЛ СТЕК — функции кадров по порядку (у адресов возврата — байт
# назад: сам вызов).
functions() {
    local frame off first=1
    for frame in $2; do
        [[ $frame == *"/bin/$1+0x"* ]] || continue
        off=$((${frame##*+}))
        ((first)) || off=$((off - 1))
        first=0
        addr2line -f -e "$work/root/bin/$1" "$(printf '%#x' "$off")" | head -1
    done | tr '\n' ' '
}
check() { # check ЗАДАНИЕ ФАЙЛ ПРИЧИНА ФУНКЦИИ
    local out stack names
    out=$(console run "$1") && fail "$1: код выхода 0: $out"
    out=$(console log 1000 --program "$1")
    grep -Eq "$1\[[0-9]+\]: $3" <<<"$out" || fail "$1: нет причины: $out"
    stack=$(grep -a " $1\[[0-9]*\]: stack: \|$1\[[0-9]*\]: stack: " <<<"$out" | tail -1)
    stack=${stack#*stack: }
    [[ -n $stack ]] || fail "$1: нет стека: $out"
    names=$(functions "$2" "$stack")
    grep -Eq "$4" <<<"$names" || fail "$1: функции «$names», стек: $stack"
    echo "ok   $1: $names"
}
check segv crash "killed: exception 14: segfault at 0x8 " "^level3 .*level2 .*level1 .*main "
check frames frames "killed: exception 14: segfault at 0x8 " "^level3 level2 level1 main "
frames=$(console log 1000 --program frames | grep -a "stack: " | tail -1)
[[ $(grep -o " /bin/frames+" <<<"$frames" | wc -l) -ge 4 ]] || fail "frames: цепочка rbp не достоверна: $frames"
check reraise crash "killed by signal 11 \(SIGSEGV\) after exception 14: segfault at 0x8 " "^level3 .*level2 .*level1 .*main "
check abort crash "killed by signal 6 \(SIGABRT\)" "level3 .*level2 .*level1 .*main "
check denied crash "syscall 57 \(fork\) is outside profile bun: killed" "level3 .*level2 .*level1 .*main "
console run exit >/dev/null && fail "exit: код 0"
console run ok >/dev/null || fail "ok: код не 0"
console run segv >/dev/null && fail "segv: код 0"
console run hang >/dev/null && fail "hang: код 0"
log_has "job hang: still running after 3 s: killed" || fail "hang: не завершено по сроку"

out=$(console ps)
for what in "segv \(crashes: 2\): killed: exception 14" "denied \(crashes: 1\): syscall 57 \(fork\) is outside profile bun" \
    "exit \(crashes: 1\): exited with code 3" "abort \(crashes: 1\): killed by signal 6"; do
    grep -Eq "^  [0-9-]+ [0-9:.]+ $what" <<<"$out" || fail "ps: нет «$what»: $out"
done
grep -q " ok (crashes" <<<"$out" && fail "ps: код 0 сочтён падением: $out"
grep -q " hang (crashes" <<<"$out" && fail "ps: завершение по сроку сочтено падением: $out"
[[ $(grep -c "^    stack: /bin/" <<<"$out") == 5 ]] || fail "ps: стеков не 5: $out"
echo "ok   ps: последние падения со стеком"
log_has "lock\[[0-9]*\]: listening: sealed" || fail "lock: программа не запечатана"
curl --silent --max-time 10 "http://127.0.0.1:$((HOST_PORT + 2))/" >/dev/null || true
for ((i = 0; i < 30; i++)); do out=$(console ps); [[ $out == *" lock (crashes"* ]] && break; sleep 1; done
grep -Eq " lock \(crashes: [0-9]+\): syscall 72 \(fcntl\) is outside profile bun \(sealed\)" <<<"$out" ||
    fail "lock: запечатанный процесс пережил запретную блокировку: $out"
echo "ok   lock: блокировка без file_locks завершает и запечатанный процесс"
log_lacks "stack-secret" || fail "данные стека попали в лог"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
echo "ok   crash-report"
