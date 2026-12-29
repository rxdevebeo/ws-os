#!/usr/bin/env bash
# Программа, которая пишет на несуществующие адреса своей сети, не задерживает
# первое соединение другой программы с новым адресом той же сети
# (userland/c/dead-neighbours.c). Живые адреса — guestfwd QEMU: на ARP о
# них сеть QEMU отвечает, об остальных молчит.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/qemu-server.sh
mkdir -p out
work=$(mktemp -d out/test-dead-neighbours.XXXXXX)
root=$work/root
mkdir -p "$root/bin"
gcc -Wall -Wextra -Werror -O2 -static userland/c/dead-neighbours.c -o "$root/bin/dead-neighbours"
cat >"$work/manifest.toml" <<'TOML'
[program.flood]
command = ["/bin/dead-neighbours", "flood", "30"]
# Место на 80 сокетов UDP.
kernel_heap_kib = 16384
profile = "unrestricted"
outbound = ["10.0.2.0/24:*"]
restart = false

[program.visit]
command = ["/bin/dead-neighbours", "visit", "5"]
profile = "unrestricted"
outbound = ["10.0.2.0/24:*"]
restart = false
TOML
export PROFILE=${PROFILE:-release} ROOTFS=$root MANIFEST=$work/manifest.toml MEMORY=1G SMP=${SMP:-1}
export DISK= RELEASE_DISK= DATA_DISK= FILES_DISK= TIMEOUT=${TIMEOUT:-300}
HOST_PORT=${HOST_PORT:-18080}
NETDEV=user,id=n0,hostfwd=tcp:127.0.0.1:$HOST_PORT-10.0.2.15:8080
for ((i = 201; i <= 212; i++)); do NETDEV+=",guestfwd=tcp:10.0.2.$i:7-cmd:cat"; done
export HOST_PORT NETDEV
start_server dead-neighbours
said() { tr -d '\r' <"$log" | sed -n "s/.*$1\[[0-9]*\]: //p"; }
for ((i = 0; i < 120; i++)); do
    [[ -z $(said visit | grep '^worst\|^FAIL') || -z $(said flood | grep '^sent\|^FAIL') ]] || break
    log_lacks_now 'panicked\|EXCEPTION' || fail "ядро: $(grep -a -m1 'panicked\|EXCEPTION' "$log")"
    sleep 1
done
said flood | grep -q '^sent' || fail "flood: $(said flood | tail -3)"
worst=$(said visit | awk '$1 == "worst" { print $2 }')
[[ -n $worst ]] || fail "visit: $(said visit | tail -3)"
# Запрос ARP повторяется через секунду: столько и ждала бы программа без мест.
((worst < 700)) || fail "первое соединение ждало до $worst мс"
echo "ok   мёртвые адреса одной программы: первое соединение другой с новым адресом — до $worst мс"
rm -rf -- "$work"
