#!/usr/bin/env bash
# Захваченный процесс SSH в QEMU: вместо sshd в ядро встроена программа
# userland/src/bin/sshhostile.rs. Она пробует открыть консоль без входа,
# войти с выдуманной подписью, взять вторую подпись ключом хоста, перебрать
# ключи, прислать слишком длинный кадр, открыть сокет, получить исполняемую
# память и занять место сеанса навсегда. Каждый раз ядро завершает сеанс, а
# следующее соединение обслуживается.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
keys=out/ssh-hostile
rm -rf "$keys"
mkdir -p "$keys"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys

cargo build -q --release -p wsos-userland --bin sshhostile --target x86_64-unknown-none --target-dir "$WSOS_TARGET_DIR"
export WSOS_SSHD_ELF=$WSOS_TARGET_DIR/x86_64-unknown-none/release/sshhostile

source tools/qemu-server.sh
ssh_port=$((HOST_PORT + 1))
# Строка SSH — через десятки мс после HTTP: ждать её саму.
WSOS_READY_LOG="ssh: listening on port 22" start_server ssh-hostile
grep -q "ssh: listening on port 22" "$log" || fail "SSH не запущен"

# attack БАЙТ ОТВЕТЫ СТРОКА_ЛОГА: что процесс успел сообщить и что записало ядро.
attack() {
    local got
    got=$(python3 -I - "$ssh_port" "$1" <<'EOF'
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=30)
s.sendall(sys.argv[2].encode())
data = b""
try:
    while chunk := s.recv(4096):
        data += chunk
except ConnectionResetError:
    pass
print(" ".join(data.decode().split()))
EOF
    ) || fail "$1: соединение не закрыто за 30 с"
    [[ $got == "$2" ]] || fail "$1: процесс получил «$got» вместо «$2»"
    sleep 1
    grep -aq "$3" "$log" || fail "$1: в логе нет «$3»"
}
attack c "" "broke the protocol: console before login"
attack l "signed no" "broke the protocol: console before login"
[[ $(grep -ac "broke the protocol: console before login" "$log") == 2 ]] || fail "l: консоль после отказа во входе"
attack s "signed" "broke the protocol: second host signature before login"
attack q "no no no no" "too many authentication failures"
attack f "" "broke the protocol: frame length"
attack n "" "syscall 41 (socket) is outside profile ssh: killed"
attack m "" "syscall 9 (mmap) is outside profile ssh: killed"
attack z "" "authentication timeout"
# Мест хватает и после восьми захваченных процессов (сеансов — 6).
attack c "" "broke the protocol: console before login"
[[ $(metric ssh_active) == 0 ]] || fail "ssh_active=$(metric ssh_active)"
[[ $(metric ssh_logins) == 0 ]] || fail "ssh_logins=$(metric ssh_logins)"
grep -aq "ssh-command" "$log" && fail "команда выполнена без входа"
if grep -aq "EXCEPTION\|panic" "$log"; then fail "ошибка в логе ядра"; fi
curl --silent --fail --max-time 5 "$url/healthz" >/dev/null || fail "HTTP не отвечает"
echo "ok   ssh-hostile: консоль без входа, выдуманная подпись, вторая подпись ключом хоста, перебор ключей," \
    "длинный кадр, сокет, исполняемая память, зависание — сеанс завершён, ядро работает"
