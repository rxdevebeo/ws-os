#!/usr/bin/env bash
# Проверка SSH-консоли в QEMU клиентом OpenSSH (протокол — в процессе
# кольца 3, `sshd`; захваченный процесс — tools/test-ssh-hostile.sh): ключ хоста, вход по ключу,
# отказ чужому ключу и паролю, команды, интерактивная консоль, log -f,
# тайм-аут входа, освобождение ресурсов. Ключи — временные, в out/ssh-test.
# Вторая загрузка — без доверия шлюзу NAT (лимиты на адрес действуют, С1):
# второе неавторизованное соединение адреса закрывается, пока первое
# держит место; вошедшие сеансы того же адреса работают.
set -euo pipefail
cd "$(dirname "$0")/.."
keys=out/ssh-test
rm -rf "$keys"
mkdir -p "$keys"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-other -f "$keys/other"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys

source tools/qemu-server.sh
ssh_port=$((HOST_PORT + 1))
start_server ssh
log_has "ssh: listening on port 22" || fail "SSH не запущен: $(grep -a 'ssh:\|rng:' "$log" | tail -2)"
log_has "rng: seeded from" || fail "нет источника случайных чисел"

echo "[127.0.0.1]:$ssh_port $(cut -d' ' -f1,2 "$keys/host_ed25519.pub")" >"$keys/known_hosts"
# Строгая проверка ключа хоста: он должен совпасть со встроенным при сборке.
ssh_opts=(-F /dev/null -p "$ssh_port" -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$keys/known_hosts"
    -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=20 -o LogLevel=ERROR)
# Команда завершается с кодом выхода (exit-status): 0, для неизвестной — 2.
# stdin закрыт (</dev/null): вывод не должен теряться после EOF клиента.
run() { timeout 60 ssh "${ssh_opts[@]}" -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null; }

# Баннер до входа не называет реализацию (vendor/README.md, sunset).
exec 3<>"/dev/tcp/127.0.0.1/$ssh_port"
IFS= read -r -t 10 banner <&3 || true
exec 3<&- 3>&-
[[ ${banner%$'\r'} == "SSH-2.0-Server" ]] || fail "баннер SSH «${banner%$'\r'}», а не SSH-2.0-Server"
out=$(run version) || fail "ssh version: код $?"
[[ $out == "WS-OS "* ]] || fail "ssh version вывел «$out»"
rc=0; run frobnicate >/dev/null || rc=$?
[[ $rc == 2 ]] || fail "неизвестная команда: код $rc вместо 2"
# Вывод — целиком, затем grep: grep -q выходит на первой строке, и ssh при
# pipefail падал бы на записи остатка (EPIPE).
out=$(run metrics) || fail "ssh metrics: код $?"
grep -q "^ssh_logins " <<<"$out" || fail "ssh metrics без счётчиков"
grep -q "ssh: listening" <<<"$(run "log 5")" || grep -q "ssh: listening" <<<"$(run "log 200")" ||
    fail "log не показывает историю"
# Отдельная история предупреждений: только строки с WARNING.
warn=$(run "log warnings") || fail "log warnings"
grep -v -q WARNING <<<"${warn:-WARNING}" && fail "log warnings: строка без WARNING: $(grep -v -m1 WARNING <<<"$warn")"
grep -q "^port 22 " <<<"$(run net)" || fail "net без пула SSH"
grep -q "unknown command" <<<"$(run frobnicate || true)" || fail "неизвестная команда без сообщения"

# Интерактивная консоль с PTY: команды из ввода, выход по exit.
out=$(printf 'help\r\nuptime\r\nexit\r\n' | timeout 60 ssh -tt "${ssh_opts[@]}" -i "$keys/client" wsos@127.0.0.1 2>/dev/null | tr -d '\r') || true
grep -q "kernel console" <<<"$out" || fail "интерактивная консоль: нет приветствия"
grep -q "log -f" <<<"$out" || fail "интерактивная консоль: нет вывода help"
grep -Eq "^[0-9]+d [0-9]{2}:" <<<"$out" || fail "интерактивная консоль: нет вывода uptime"

# Протокол ведёт процесс кольца 3, ключ хоста — у ядра. Смена ключей шифра
# посреди сеанса (новая подпись ядра) вывод не теряет; обмен ключами —
# постквантовый, если клиент умеет.
out=$( (for _ in $(seq 80); do printf 'metrics\n'; done; echo exit) |
    timeout 240 ssh -v -T "${ssh_opts[@]}" -o LogLevel=DEBUG1 -o RekeyLimit=32K -i "$keys/client" wsos@127.0.0.1 2>"$keys/rekey.log") ||
    fail "консоль со сменой ключей: код $?, $(tail -1 "$keys/rekey.log")"
[[ $(grep -c "^ssh_logins " <<<"$out") == 80 ]] || fail "смена ключей: ответов $(grep -c "^ssh_logins " <<<"$out") из 80"
rekeys=$(grep -c "SSH2_MSG_NEWKEYS received" "$keys/rekey.log")
((rekeys >= 5)) || fail "ключи сменились $rekeys раз"
if grep -q '^mlkem768x25519-sha256$' <<<"$(ssh -Q kex)"; then
    grep -q "kex: algorithm: mlkem768x25519-sha256" "$keys/rekey.log" || fail "обмен ключами: $(grep -m1 'kex: algorithm' "$keys/rekey.log")"
fi
# На соединение — один процесс; прежние завершились вместе с сеансами.
ps=$(run ps) || fail "ssh ps: код $?"
count=$(grep -cE "^ *[0-9]+ wsos:ssh " <<<"$ps") || true
[[ $count == 1 ]] || fail "процессов SSH: $count вместо одного"

# Генератор пополняется раз в минуту и там, где нет RDRAND: тогда — от
# virtio-rng. Так и в QEMU без KVM.
for ((i = 0; i < 120; i++)); do
    reseeds=$(run "metrics" | awk '$1 == "rng_reseeds" { print $2 }') || true
    ((${reseeds:-0} == 0)) || break
    sleep 1
done
((${reseeds:-0} > 0)) || fail "генератор не пополнился за две минуты: $(grep -a 'rng:' "$log" | tail -2)"

# log -f показывает новые строки: запрос к сайту попадает в лог через метрики не сразу,
# поэтому ждём строку метрик, которая выводится раз в 10 с.
out=$(timeout 14 ssh "${ssh_opts[@]}" -i "$keys/client" wsos@127.0.0.1 "log -f" </dev/null 2>/dev/null) || true
grep -q "metrics:" <<<"$out" || fail "log -f не показал новую строку метрик за 14 с"

# Чужой ключ и пароль — отказ: «Permission denied» и никакого вывода.
out=$(timeout 30 ssh "${ssh_opts[@]}" -i "$keys/other" wsos@127.0.0.1 version 2>&1) || true
[[ $out == *"Permission denied"* && $out != *WS-OS* ]] || fail "чужой ключ: «$out»"
out=$(timeout 30 ssh "${ssh_opts[@]}" -o PreferredAuthentications=password -o PubkeyAuthentication=no \
    wsos@127.0.0.1 version 2>&1) || true
[[ $out == *"Permission denied"* && $out != *WS-OS* ]] || fail "вход без ключа: «$out»"
failures=$(metric ssh_auth_failures)
[[ $failures -ge 1 ]] || fail "ssh_auth_failures=$failures после чужого ключа"

# Подключение без входа закрывается по тайм-ауту (10 с).
start=$(date +%s)
python3 -I - "$ssh_port" <<'EOF' || fail "соединение без входа не закрылось за 25 с"
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=25)
s.recv(256)  # приветствие сервера
while s.recv(4096):
    pass
EOF
waited=$(( $(date +%s) - start ))
((waited >= 8)) || fail "соединение без входа закрыто через $waited с, раньше тайм-аута"

sleep 2
[[ $(metric ssh_active) == 0 ]] || fail "ssh_active=$(metric ssh_active) после сеансов"
logins=$(metric ssh_logins)
if ! log_lacks "EXCEPTION\|panic"; then fail "ошибка в логе ядра"; fi
echo "ok   ssh: ключ хоста, вход по ключу ($logins входов), отказ чужому ключу и паролю ($failures отказов)," \
    "команды, консоль с PTY, смена ключей ($rekeys), log -f, тайм-аут входа через $waited с"

# С1: лимиты на адрес без доверия шлюзу (все клиенты QEMU — с 10.0.2.2).
kill $qemu
wait $qemu 2>/dev/null || true
WSOS_TRUST_GATEWAY=0 start_server ssh-c1
python3 -I - "$ssh_port" <<'EOF' || fail "С1: второе неавторизованное соединение адреса"
import socket, sys, time
port = int(sys.argv[1])
a = socket.create_connection(("127.0.0.1", port), timeout=20)
a.recv(256)  # приветствие: первое соединение занимает место неавторизованного
start = time.time()
b = socket.create_connection(("127.0.0.1", port), timeout=20)
data = b""
try:
    while chunk := b.recv(4096):
        data += chunk
except ConnectionResetError:
    pass
took = time.time() - start
# Второе закрыто без приветствия после ~0,5 с ожидания (UNAUTH_WAIT_MS);
# первое ещё открыто.
assert not data.startswith(b"SSH-"), data
assert 0.3 <= took < 8, took
a.setblocking(False)
try:
    assert a.recv(1) != b""
except BlockingIOError:
    pass
EOF
[[ $(metric ssh_unauth_rejected) -ge 1 ]] || fail "С1: ssh_unauth_rejected $(metric ssh_unauth_rejected)"
out=$(run version) || fail "С1: вход после неавторизованных: код $?"
[[ $out == "WS-OS "* ]] || fail "С1: version «$out»"
# Вошедший сеанс держит место, второе соединение того же адреса входит.
timeout 20 ssh "${ssh_opts[@]}" -i "$keys/client" wsos@127.0.0.1 "log -f" </dev/null >/dev/null 2>&1 &
follower=$!
sleep 3
out=$(run version) || fail "С1: второй вход при открытом сеансе: код $?"
kill $follower 2>/dev/null || true
wait $follower 2>/dev/null || true
echo "ok   С1: второе неавторизованное соединение адреса закрыто (ssh_unauth_rejected $(metric ssh_unauth_rejected)), вход с адреса работает"

# С2: жёсткий бан адреса не закрывает ему SSH (HTTP ядра — закрывает).
out=$(run ban 10.0.2.2 120 hard test) || fail "С2: ban: $out"
curl --silent --fail --max-time 3 "$url/healthz" >/dev/null && fail "С2: HTTP открыт адресу под жёстким баном"
out=$(run version) || fail "С2: SSH закрыт адресу под жёстким баном: код $?"
out=$(run unban 10.0.2.2) || fail "С2: unban: $out"
curl --silent --fail --max-time 5 "$url/healthz" >/dev/null || fail "С2: после unban HTTP закрыт"
echo "ok   С2: жёсткий бан адреса закрыл HTTP, SSH работает; unban — с консоли"
