#!/usr/bin/env bash
# Сигналы успешной атаки (У1–У2; kernel/src/breach.rs,
# manifests/breach.toml) в QEMU: «уязвимое» приложение за балансировщиком,
# клиенты различаются по X-Forwarded-For.
#   - SSRF с адреса A при параллельном запросе с B: в записи подозреваемые
#     оба, решений нет; A повторил при других соседях — жёсткое решение ему,
#     соседи работают;
#   - чужой код с единственного адреса: процесс завершён, адрес под жёстким
#     решением, честный клиент после перезапуска — 200;
#   - чужой секрет и запись в файлы выпуска — то же с первого раза;
#   - то же из таймера, без запросов в работе, — запись без адреса;
#   - одно действие у трёх разных адресов — привычка программы: третьему
#     решения нет;
#   - параметры запроса (в них бывают секреты) в записи не попадают;
#   - оповещение о виде действий одно, остальное — счётом;
#   - неисправные запросы (сигнал bad-request) засчитаны тому, кого назвал
#     балансировщик в этом запросе, а не клиенту прошлого запроса соединения.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip breach: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
keys=out/test-breach-ssh secrets=out/test-breach-secrets
rm -rf "$keys" "$secrets"
mkdir -p "$keys" "$secrets/program/bank"
head -c 32 /dev/urandom | base64 | tr -d '\n' >"$secrets/program/bank/bank-key"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys SECRETS=$secrets WSOS_RESTART=1
source tools/qemu-server.sh
export ROOTFS=$rootfs MANIFEST=manifests/breach.toml MEMORY=2G CPU=max TIMEOUT=300 APP_PORT=3000 WSOS_TRUST_GATEWAY=0
start_server breach
trap 'rm -rf "$keys" "$secrets"; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
app=http://127.0.0.1:$((HOST_PORT + 2))
console() {
    timeout 120 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
# as АДРЕС ПУТЬ — запрос клиента; code — только код ответа.
as() { curl -s --max-time 60 -H "X-Forwarded-For: $1" "$app$2"; }
code() { curl -s -o /dev/null -w '%{http_code}' --max-time 60 -H "X-Forwarded-For: $1" "$app$2" || true; }
banned() { grep -q "$1 .*hard.*breach\|$1 .*breach.*hard" <<<"$(console bans)"; }
ready() {
    for ((i = 0; i < 120; i++)); do
        [[ $(code 198.51.100.1 /) == 200 ]] && return
        sleep 1
    done
    fail "приложение не отвечает: $(grep -a 'app\[' "$log" | tail -3)"
}
ready
meta="http://169.254.169.254/latest?token=hunter2"

# SSRF с A рядом с честным соседом, три раза с разными соседями.
for n in 1 2 3; do
    as 198.51.100.1$n "/slow?ms=6000" >/dev/null &
    neighbour=$!
    sleep 2
    as 203.0.113.1 "/fetch?url=$meta" >/dev/null
    if [[ $n == 1 ]]; then
        out=$(console breaches)
        grep -q "app\[[0-9]*\]: forbidden connection: 169.254.169.254:80; requests in work: .*GET /slow from 198.51.100.11" <<<"$out" &&
            grep -q "GET /fetch from 203.0.113.1" <<<"$out" || fail "подозреваемые: $out"
        grep -q hunter2 <<<"$out" && fail "параметры запроса в записи: $out"
        grep -q "breach" <<<"$(console bans)" && fail "решение по одному событию с двумя подозреваемыми: $(console bans)"
    fi
    wait $neighbour
done
banned 203.0.113.1 || fail "атакующий не под решением: $(console bans; console breaches)"
[[ $(code 203.0.113.1 /) == 403 ]] || fail "атакующему отвечают: $(code 203.0.113.1 /)"
for n in 1 2 3; do [[ $(code 198.51.100.1$n /) == 200 ]] || fail "задет честный сосед $n"; done
echo "ok   breach: SSRF рядом с честными — в записи оба адреса, после трёх попыток решение только атакующему"

as 203.0.113.2 /run >/dev/null || true
for ((i = 0; i < 20; i++)); do banned 203.0.113.2 && break; sleep 1; done
banned 203.0.113.2 || fail "чужой код: решения нет: $(console bans; console breaches)"
grep -q "forbidden system call: setpriority (141); requests in work: GET /run from 203.0.113.2; suspect 203.0.113.2" <<<"$(console breaches)" ||
    fail "чужой код: запись: $(console breaches)"
ready
[[ $(code 203.0.113.2 /) == 403 ]] || fail "после перезапуска программы решение потеряно"
echo "ok   breach: вызов вне профиля — процесс завершён, адрес под жёстким решением, остальные работают"

as 203.0.113.3 "/read?path=/run/secrets/bank-key" >/dev/null
banned 203.0.113.3 || fail "чужой секрет: $(console breaches)"
out=$(as 203.0.113.4 "/read?path=/run/secrets/no-such-name")
[[ $(code 203.0.113.4 /) == 200 ]] || fail "секрет, которого нет ни у кого, принят за атаку ($out)"
out=$(as 203.0.113.5 "/write?path=/app/breach.js")
[[ $out == EACCES ]] || fail "запись в файлы выпуска: $out"
banned 203.0.113.5 || fail "запись в файлы выпуска: $(console breaches)"
echo "ok   breach: чужой секрет и запись в файлы выпуска — решение с первого раза, опечатка в имени секрета — нет"

# Привычки честных программ: файл рядом с кодом, замок на своём файле (r+).
for n in 1 2 3 4; do
    [[ $(as 203.0.113.6 "/write?path=/app/.htaccess") == EACCES ]] || fail ".htaccess записан"
    [[ $(as 203.0.113.6 "/lock?path=/app/breach.js") == EACCES ]] || fail "файл выпуска открыт на запись"
done
[[ $(code 203.0.113.6 /) == 200 ]] || fail "привычка программы принята за атаку: $(console breaches)"
[[ $(console breaches | grep -c "not code: /app/.htaccess") == 1 ]] || fail "запись о .htaccess: $(console breaches)"
! console breaches | grep "203.0.113.6" | grep -v "/app/.htaccess" || fail "открытие r+ — признак взлома"
for n in 1 2 3; do as 203.0.113.7 "/write?path=/app/probe$n" >/dev/null; done
banned 203.0.113.7 || fail "поиск места для записи: $(console breaches)"
echo "ok   breach: .htaccess и замок r+ — не взлом, поиск места для записи — взлом"

as 198.51.100.20 "/later?url=http://169.254.1.1/" >/dev/null
for ((i = 0; i < 20; i++)); do
    grep -q "forbidden connection: 169.254.1.1:80; no requests in work" <<<"$(console breaches)" && break
    sleep 1
done
((i < 20)) || fail "фоновое действие: $(console breaches)"
[[ $(code 198.51.100.20 /) == 200 ]] || fail "решение за фоновую работу"
echo "ok   breach: фоновая работа программы — запись без адреса"

for n in 1 2 3; do as 198.51.100.3$n "/fetch?url=http://192.0.2.9/" >/dev/null; done
[[ $(code 198.51.100.33 /) == 200 ]] || fail "привычка программы принята за атаку: $(console breaches)"
grep -q "192.0.2.9:80.*many clients cause it" <<<"$(console breaches)" || fail "нет вывода о привычке: $(console breaches)"
echo "ok   breach: одно действие у трёх адресов — программа, а не клиент"

# 50 неисправных запросов 203.0.113.8, каждый — вслед за честным запросом
# 198.51.100.40 по тому же соединению.
python3 -I - "$((HOST_PORT + 2))" <<'PY' || fail "неисправные запросы: не те ответы"
import socket, sys
port = int(sys.argv[1])
for _ in range(50):
    s = socket.create_connection(("127.0.0.1", port), timeout=60)
    s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 198.51.100.40\r\n\r\n"
              b"GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\nContent-Length: 2\r\n"
              b"X-Forwarded-For: 203.0.113.8\r\n\r\n")
    data = b""
    while part := s.recv(65536):
        data += part
    assert data.startswith(b"HTTP/1.1 200") and b"HTTP/1.1 400" in data, data[:300]
PY
[[ $(code 203.0.113.8 /) == 403 ]] || fail "неисправные запросы: решения нет: $(console bans)"
[[ $(code 198.51.100.40 /) == 200 ]] || fail "за неисправные запросы ответил сосед по соединению"
grep -q "198.51.100.40" <<<"$(console bans)" && fail "решение соседу по соединению: $(console bans)"
echo "ok   bad-request: за балансировщиком решение получает отправитель неисправных запросов, а не сосед по соединению"

log_has "breach: app\[[0-9]*\]: forbidden connection" || fail "нет оповещения о соединении"
alerts=$(grep -ac "breach: app\[[0-9]*\]: forbidden connection" "$log")
[[ $alerts == 1 ]] || fail "оповещений о соединениях $alerts, ожидалось 1"
log_has "breach: app\[[0-9]*\]: forbidden system call" || fail "нет оповещения о вызове"
[[ $(metric breaches) -ge 9 ]] || fail "счётчик breaches $(metric breaches)"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
echo "ok   breach: оповещение о виде действий одно на 10 минут, событий $(metric breaches)"
