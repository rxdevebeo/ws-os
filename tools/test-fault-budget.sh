#!/usr/bin/env bash
# Программа из одних исключений не выходит за cpu_percent
# (userland/c/fault-budget.c). Одна и та же программа по очереди: без предела
# и с четвертью ядра. Сравниваются исключения за секунду, которые посчитала
# она сама: время «на счёте» (`ps`) показало бы четверть и тогда, когда
# исключения в него не попадают.
#   tools/test-fault-budget.sh        одно ядро и два
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/qemu-server.sh
mkdir -p out
work=$(mktemp -d out/test-fault-budget.XXXXXX)
root=$work/root
mkdir -p "$root/bin"
gcc -Wall -Wextra -Werror -O2 -static userland/c/fault-budget.c -o "$root/bin/fault-budget"
cat >"$work/manifest.toml" <<'TOML'
[program.free]
command = ["/bin/fault-budget", "5", "8"]
profile = "unrestricted"
restart = false

[program.capped]
command = ["/bin/fault-budget", "27", "8"]
profile = "unrestricted"
cpu_percent = 25
restart = false
TOML
export PROFILE=${PROFILE:-release} ROOTFS=$root MANIFEST=$work/manifest.toml MEMORY=512M
export DISK= RELEASE_DISK= DATA_DISK= FILES_DISK= TIMEOUT=${TIMEOUT:-400}
said() { tr -d '\r' <"$log" | sed -n "s/.*$1\[[0-9]*\]: //p"; }
rate() { said "$1" | awk -v k="$2" '$1 == k { print $2 }'; }
for SMP in ${SMP:-1 2}; do
    export SMP
    start_server fault-budget
    for ((i = 0; i < 300; i++)); do
        ! said capped | grep -q "^done" || break
        log_lacks_now 'panicked\|EXCEPTION' || fail "ядро: $(grep -a -m1 'panicked\|EXCEPTION' "$log")"
        log_lacks_now '\(free\|capped\)\[[0-9]*\]: exited' || fail "программа завершилась: $(tail -3 "$log")"
        sleep 1
    done
    ((i < 300)) || fail "программа не дошла до конца: $(tail -3 "$log")"
    for kind in ill pages; do
        free=$(rate free $kind) capped=$(rate capped $kind)
        [[ -n $free && -n $capped ]] && ((free > 0)) || fail "$kind: нет чисел"
        percent=$((capped * 100 / free))
        # Запас — долг последнего тика и неровный ход QEMU. Когда вход в программу
        # на счёт не попадал, выходило 34–36.
        ((percent <= 31)) || fail "$kind, ядер $SMP: $percent % от работы без предела вместо 25 ($capped и $free в секунду)"
        ((percent >= 10)) || fail "$kind, ядер $SMP: только $percent % ($capped и $free в секунду)"
        echo "ok   $kind, ядер $SMP: $capped в секунду при cpu_percent = 25, без предела $free — $percent %"
    done
    kill -9 "$qemu"
    wait "$qemu" 2>/dev/null || true
done
rm -rf -- "$work"
