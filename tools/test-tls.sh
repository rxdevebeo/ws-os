#!/usr/bin/env bash
# Терминатор TLS (этап 6) в QEMU рядом с приложением (userland/js/load.js):
# userland/tls-rs (rustls, tools/tls-rs.sh). Секреты — раздел secrets ramdisk
# (SECRETS при сборке), в ядро не встраиваются:
#   - HTTPS с проверкой сертификата; запрос доходит до приложения через
#     входную точку ядра, адрес клиента — из PROXY protocol (X-Forwarded-For —
#     адрес клиента, а не терминатора);
#   - у приложения в окружении нет TLS_CERT и TLS_KEY;
#   - тело 1 МиБ туда и обратно (SHA-256);
#   - соединения keep-alive с ответами 64 КиБ не встают;
#   - WebSocket: 101, приветствие программы и эхо через терминатор;
#   - бюджет рукопожатий: молчащие соединения (TCP без ClientHello) сверх
#     предела на адрес закрываются сразу, остальные — через HANDSHAKE_S (10 с),
#     после этого HTTPS снова работает;
#   - сессии TLS переживают перезапуск терминатора (билеты, ключи — у ядра);
#   - ключ хоста SSH — из секретов (ssh-keyscan сверяется с ним).
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip tls: нет $BUN"; exit 0; }
tls_bin=$(tools/tls-rs.sh) || { (($? == 3)) || { echo "FAIL tls: userland/tls-rs не собирается"; exit 1; }; echo "skip tls: зависимости tls-rs не в кэше cargo"; exit 0; }
rootfs=$(BUN=$BUN TLS_BIN=$tls_bin ROOTFS=${WSOS_TARGET_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/target}/rootfs-tls tools/bun-rootfs.sh)
source tools/qemu-server.sh

# Секреты теста: самоподписанный сертификат P-256 и свой ключ хоста SSH.
secrets=out/test-tls-secrets
rm -rf "$secrets"
mkdir -p "$secrets/tls" "$secrets/ssh"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=wsos.test \
    -addext subjectAltName=DNS:wsos.test -keyout "$secrets/tls/key.pem" -out "$secrets/tls/cert.pem" 2>/dev/null
ssh-keygen -q -t ed25519 -N "" -f "$secrets/host" -C wsos-test
python3 -I tools/ssh-keys.py host-seed "$secrets/host" >"$secrets/ssh/host_ed25519"
mv "$secrets/host" "$secrets/host.pub" out/
# Свои ключи SSH: встроенный при сборке ключ хоста — другой (должен победить
# ключ из секретов), клиентский — для команд консоли.
keys=out/test-tls-ssh
rm -rf "$keys"
mkdir -p "$keys"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-embedded -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
trap 'rm -rf "$secrets" "$keys" out/host out/host.pub; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT

export ROOTFS=$rootfs SECRETS=$secrets MEMORY=2G CPU=max TIMEOUT=300 APP_PORT=3000 TLS_PORT=443
# Канал терминатора меняют с другого ядра.
export SMP=${SMP:-4} WSOS_ARM_DELAY_US=${WSOS_ARM_DELAY_US:-20}
WSOS_INIT="/bin/bun /app/load.js" WSOS_TLS_INIT=/bin/wsos-tls start_server tls
trap 'rm -rf "$secrets" "$keys" out/host out/host.pub; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
tls_port=$((HOST_PORT + 3))
https=(curl --silent --show-error --fail --max-time 20 --cacert "$secrets/tls/cert.pem"
    --resolve "wsos.test:$tls_port:127.0.0.1")
base=https://wsos.test:$tls_port
for ((i = 0; i < 120; i++)); do
    "${https[@]}" "$base/" >/dev/null 2>&1 && break
    sleep 1
done
log_has "tls\[[0-9]*\]: tls listening on 443" || fail "терминатор не запустился"
log_has "listening on port 443 (.*TLS terminator, public)" || fail "порт 443 не открыт снаружи"
log_has "secrets: 3 files" || fail "нет раздела секретов: $(grep -a 'secrets' "$log" | head -2)"

headers=$("${https[@]}" "$base/headers") || fail "HTTPS: /headers"
xff=$(python3 -c 'import json,sys; print(json.load(sys.stdin).get("x-forwarded-for", ""))' <<<"$headers")
[[ $xff == 10.0.2.2 ]] || fail "X-Forwarded-For «$xff» вместо адреса клиента 10.0.2.2"
proto=$(python3 -c 'import json,sys; print(json.load(sys.stdin).get("x-forwarded-proto", ""))' <<<"$headers")
[[ $proto == https ]] || fail "HTTPS: X-Forwarded-Proto '$proto', ожидалось https"
echo "ok   терминатор: HTTPS с проверкой сертификата; адрес клиента из PROXY: X-Forwarded-For $xff, X-Forwarded-Proto $proto"

envkeys=$("${https[@]}" "$base/env-keys")
grep -q "TLS_KEY\|TLS_CERT" <<<"$envkeys" && fail "у приложения в окружении ключ TLS: $envkeys"
echo "ok   у приложения нет TLS_CERT и TLS_KEY ($envkeys)"

head -c 1048576 /dev/urandom >out/test-tls.body
want=$(sha256sum out/test-tls.body | cut -d' ' -f1)
got=$("${https[@]}" --data-binary @out/test-tls.body -H "Content-Type: application/octet-stream" "$base/echo")
rm -f out/test-tls.body
[[ $got == "1048576 $want" ]] || fail "тело 1 МиБ через TLS: «$got»"
echo "ok   тело 1 МиБ через TLS, SHA-256 совпадает"

# Соединения keep-alive не встают: входная точка и терминатор на разных ядрах
# меняют канал, пока его просматривает epoll (WSOS_ARM_DELAY_US расширяет
# окно), и ни одно пробуждение не теряется.
python3 -I - "$tls_port" "$secrets/tls/cert.pem" <<'EOF' || fail "соединение HTTPS встало"
import concurrent.futures, socket, ssl, sys, time
port, ca = int(sys.argv[1]), sys.argv[2]
ctx = ssl.create_default_context(cafile=ca)
end = time.monotonic() + 12

def load(kb):
    done = 0
    raw = socket.create_connection(("127.0.0.1", port), timeout=8)
    with ctx.wrap_socket(raw, server_hostname="wsos.test") as s:
        f = s.makefile("rb")
        while time.monotonic() < end:
            s.sendall(f"GET /asset/{kb} HTTP/1.1\r\nHost: wsos.test\r\n\r\n".encode())
            assert b" 200 " in f.readline()
            size = 0
            while (line := f.readline().strip()):
                name, value = line.split(b":", 1)
                if name.lower() == b"content-length":
                    size = int(value)
            assert size == kb * 1024 and len(f.read(size)) == size
            done += 1
    return done

with concurrent.futures.ThreadPoolExecutor(4) as pool:
    done = list(pool.map(load, (64, 64, 64, 200)))
print("     ответов по соединениям:", *done)
EOF
echo "ok   HTTPS keep-alive: ни одно соединение не встало"

# WebSocket через терминатор: 101, приветствие программы и эхо (туннель
# входной точки с каналом терминатора — `pipe::tunnel_pipes`).
python3 -I - "$tls_port" "$secrets/tls/cert.pem" <<'EOF' || fail "WebSocket через TLS"
import base64, os, socket, ssl, sys
port, ca = int(sys.argv[1]), sys.argv[2]
ctx = ssl.create_default_context(cafile=ca)
ctx.set_alpn_protocols(["http/1.1"])
s = ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=20), server_hostname="wsos.test")
key = base64.b64encode(os.urandom(16)).decode()
s.sendall(f"GET /ws HTTP/1.1\r\nHost: wsos.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
          f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode())
buf = b""
while b"\r\n\r\n" not in buf:
    buf += s.recv(4096)
head, buf = buf.split(b"\r\n\r\n", 1)
assert b" 101 " in head.split(b"\r\n")[0], head
def frame():
    global buf
    while len(buf) < 2 or len(buf) < 2 + (buf[1] & 0x7f):
        buf += s.recv(4096)
    n = buf[1] & 0x7f
    payload, buf = buf[2:2 + n], buf[2 + n:]
    return payload
assert frame() == b"hello"
mask = os.urandom(4)
msg = b"ping over tls"
s.sendall(bytes([0x81, 0x80 | len(msg)]) + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(msg)))
assert frame() == msg
EOF
echo "ok   WebSocket через TLS: 101, приветствие и эхо"

# Билеты сессий: ключи держит ядро, и сессия возобновляется у нового
# процесса терминатора.
python3 -I - "$tls_port" "$secrets/tls/cert.pem" "$((HOST_PORT + 1))" "$keys/client" "$log" <<'EOF' || fail "сессии TLS после перезапуска терминатора"
import re, socket, ssl, subprocess, sys, time
port, ca, ssh_port, client, log = int(sys.argv[1]), *sys.argv[2:6]

def request(ctx, session=None):
    raw = socket.create_connection(("127.0.0.1", port), timeout=20)
    with ctx.wrap_socket(raw, server_hostname="wsos.test", session=session) as s:
        s.sendall(b"GET / HTTP/1.1\r\nHost: wsos.test\r\nConnection: close\r\n\r\n")
        while s.recv(4096):
            pass
        return s.session, s.session_reused

def contexts():
    for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
        ctx = ssl.create_default_context(cafile=ca)
        ctx.minimum_version = ctx.maximum_version = version
        yield ctx

kept = [(ctx, request(ctx)[0]) for ctx in contexts()]
out = subprocess.run(
    ["ssh", "-F", "/dev/null", "-p", ssh_port, "-i", client, "-o", "StrictHostKeyChecking=no",
     "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "wsos@127.0.0.1", "restart", "tls"],
    stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
print("     restart tls:", (out.stdout + out.stderr).strip())
# Билеты проверяет новый процесс, а не прежний: ждать его строки, она под
# нагрузкой отстаёт.
def started():
    with open(log, "rb") as f:
        return len(re.findall(rb"tls\[\d+\]: tls listening on 443", f.read()))
for _ in range(60):
    if started() >= 2:
        break
    time.sleep(1)
assert started() >= 2, "терминатор не перезапускался"
for _ in range(60):
    try:
        request(next(contexts()))
        break
    except OSError:
        time.sleep(1)
for ctx, session in kept:
    reused = request(ctx, session)[1]
    print(f"     {ctx.minimum_version.name}: возобновлена {reused}")
    assert reused
EOF
echo "ok   сессии TLS 1.2 и 1.3 возобновляются после перезапуска терминатора"

# Бюджет рукопожатий: 12 соединений без ClientHello с одного адреса (у NAT
# QEMU все клиенты — 10.0.2.2); предел на адрес — из строки запуска
# терминатора.
# Подключаются параллельно (по одному через NAT QEMU — секунды); файл
# out/test-tls.silent — все подключены. Очередь порта у QEMU — одно место, и на
# занятом компьютере часть подключений не доходит и до него. Сколько дошло до
# терминатора, видно по закрытым им: out/test-tls.closed.
rm -f out/test-tls.silent out/test-tls.closed
python3 -I - "$tls_port" <<'EOF' &
import concurrent.futures, socket, sys, time
def one(_):
    try:
        return socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=5)
    except OSError:
        return None
with concurrent.futures.ThreadPoolExecutor(12) as pool:
    socks = list(pool.map(one, range(12)))
open("out/test-tls.silent", "w").write(str(sum(s is not None for s in socks)))
time.sleep(14)
closed = 0
for s in filter(None, socks):
    s.setblocking(False)
    try:
        closed += s.recv(1) == b""
    except BlockingIOError:
        pass
    except OSError:
        closed += 1
open("out/test-tls.closed", "w").write(str(closed))
EOF
silent=$!
for ((i = 0; i < 50; i++)); do [[ -f out/test-tls.silent ]] && break; sleep 0.1; done
sleep 1   # терминатор принимает соединения
code=$(curl --silent --output /dev/null --write-out '%{http_code}' --max-time 3 --cacert "$secrets/tls/cert.pem" \
    --resolve "wsos.test:$tls_port:127.0.0.1" "$base/" || true)
[[ $code != 200 ]] || fail "HTTPS прошёл, хотя адрес исчерпал бюджет рукопожатий"
sleep 11  # рукопожатия молчащих истекают через 10 с (RESILIENCE Т5)
"${https[@]}" "$base/" >/dev/null || fail "HTTPS после истечения молчащих рукопожатий"
wait $silent || true
sleep 5
stats=$(grep -a -o "tls stats: .*" "$log" | tail -1 | tr -d '\r')
rejected=$(grep -o "rejected [0-9]*" <<<"$stats" | grep -o "[0-9]*")
timeouts=$(grep -o "handshake timeouts [0-9]*" <<<"$stats" | grep -o "[0-9]*")
per_ip=$(grep -a -o "([0-9]* per address)" "$log" | head -1 | grep -o "[0-9]*")
closed=$(cat out/test-tls.closed)
((closed >= 2 * per_ip)) || fail "бюджет рукопожатий: из 12 соединений до терминатора дошло $closed"
((rejected >= closed - per_ip && timeouts >= per_ip)) || fail "бюджет рукопожатий: молчащих закрыто $closed: $stats"
echo "ok   бюджет рукопожатий: лишние закрыты сразу ($rejected), молчащие — по тайм-ауту ($timeouts), затем HTTPS снова работает"

# Ключ хоста SSH — из секретов, а не встроенный при сборке.
offered=$(ssh-keyscan -t ed25519 -p "$((HOST_PORT + 1))" 127.0.0.1 2>/dev/null | awk '{print $3}')
expected=$(awk '{print $2}' out/host.pub)
[[ -n $offered && $offered == "$expected" ]] || fail "SSH: ключ хоста не из секретов"
echo "ok   ключ хоста SSH — из секретов развёртывания"

# Консоль: процессы и их вызовы (материал для профиля в манифесте).
console() {
    timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
ps=$(console ps 2>&1) || fail "ssh ps: $ps"
grep -q " bun " <<<"$ps" && grep -q " tls " <<<"$ps" || fail "ps: ожидались bun и tls: $ps"
console syscalls >out/test-tls.syscalls || fail "ssh syscalls"
echo "ok   консоль: ps — bun и tls, syscalls — в out/test-tls.syscalls"

log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
echo "ok   tls: $stats"
