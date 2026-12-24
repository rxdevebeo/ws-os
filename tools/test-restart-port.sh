#!/usr/bin/env bash
# Программа упала посреди проверки health, пока ядро ждёт ответа, в QEMU:
# порт закрывается вместе с процессом, а замена с seal = true запечатывается,
# когда слушает сама, а не на первой инструкции из-за порта прежнего запуска.
# Рядом — программа с UDP и TCP на одном порту: печать ждёт обоих.
set -euo pipefail
cd "$(dirname "$0")/.."
# Перезапуск после падения нужен этой проверке.
export WSOS_RESTART=1
source tools/qemu-server.sh
mkdir -p out
work=$(mktemp -d out/test-restart-port.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/root/bin"
gcc -static -O2 -Wall -Wextra -Werror userland/c/crash-in-check.c -o "$work/root/bin/crash-in-check"
cat >"$work/manifest.toml" <<'EOF'
[program.check]
command = ["/bin/crash-in-check"]
profile = "bun"
port = 3000
health = "/health"
seal = true

[program.pair]
command = ["/bin/crash-in-check", "pair"]
profile = "bun"
port = 3100
listen = ["3101"]
seal = true
EOF
(
    export ROOTFS=$work/root MANIFEST=$work/manifest.toml SMP=${SMP:-2} TIMEOUT=${TIMEOUT:-300}
    start_server restart-port
    said() { tr -d '\r' <"$log" | grep -ac "$1" || true; }
    # Три запуска: упали два, третий слушает.
    for ((i = 0; i < 200; i++)); do
        (($(said 'CHECK listening') >= 3)) && break
        grep -aq 'check\[[0-9]*\]: killed' "$log" && break
        kill -0 "$qemu" 2>/dev/null || fail "QEMU завершился"
        sleep 1
    done
    grep -aq 'check\[[0-9]*\]: killed' "$log" &&
        fail "замену завершило ядро: $(grep -a -m1 'check\[[0-9]*\]: killed' "$log")"
    (($(said 'CHECK listening') >= 3)) || fail "запусков со слушающим портом: $(said 'CHECK listening') из 3"
    log_has 'CHECK dies in a check' || fail "программа не падала"
    # Порядок строк каждого запуска: программа слушает, потом запечатана.
    order=$(tr -d '\r' <"$log" | sed -n 's/.*check\[[0-9]*\]: CHECK started.*/S/p; s/.*listening on port 3000.*/L/p; s/.*check\[[0-9]*\]: listening: sealed:.*/P/p; s/.*user: port 3000 closed.*/C/p; s/.*check\[[0-9]*\]: exited with code.*/X/p' | tr -d '\n')
    [[ $order =~ ^(SLP(XC|CX)){2}SL ]] || fail "порядок запусков: $order"
    grep -aq 'check\[[0-9]*\]: syscall .* outside profile' "$log" &&
        fail "вызов вне профиля: $(grep -a -m1 'outside profile' "$log")"
    for ((i = 0; i < 60; i++)); do
        (($(said 'pair\[[0-9]*\]: listening: sealed') && $(said 'CHECK both'))) && break
        sleep 1
    done
    pair=$(tr -d '\r' <"$log" | sed -n 's/.*pair\[[0-9]*\]: CHECK both.*/B/p; s/.*pair\[[0-9]*\]: listening: sealed.*/P/p; s/.*pair\[[0-9]*\]: syscall .*killed.*/K/p' | tr -d '\n')
    [[ $pair == BP || $pair == PB ]] || fail "порт с UDP и TCP: $pair"
    echo "ok   restart-port: порт закрыт вместе с процессом, замена запечатана, когда слушает сама ($order)"
)
