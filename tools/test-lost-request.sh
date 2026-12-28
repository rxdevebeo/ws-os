#!/usr/bin/env bash
# Процесс HTTP забывает запрос: событие о допуске до него не доходит
# (/test/lose-http, тестовая сборка). В QEMU:
#   - по HTTPS и напрямую: место у программы (gw_inflight) ядро отпускает само,
#     соединение сбрасывает;
#   - простой между запросами и молчащий WebSocket забытым запросом не считаются;
#   - после восьми забытых процесс перезапускается, и всё отвечает.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip lost-request: нет $BUN"; exit 0; }
tls_bin=$(tools/tls-rs.sh) || { (($? == 3)) || { echo "FAIL lost-request: userland/tls-rs не собирается"; exit 1; }; echo "skip lost-request: зависимости tls-rs не в кэше cargo"; exit 0; }
rootfs=$(BUN=$BUN TLS_BIN=$tls_bin ROOTFS=${WSOS_TARGET_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/target}/rootfs-tls tools/bun-rootfs.sh)
source tools/qemu-server.sh
secrets=out/test-lost-request-secrets
rm -rf "$secrets"
mkdir -p "$secrets/tls"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=wsos.test \
    -addext subjectAltName=DNS:wsos.test -keyout "$secrets/tls/key.pem" -out "$secrets/tls/cert.pem" 2>/dev/null
trap 'rm -rf "$secrets"; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
export ROOTFS=$rootfs SECRETS=$secrets TLS_PORT=443 MEMORY=2G CPU=max TIMEOUT=300 SMP=${SMP:-2} WSOS_GATEWAY_LOST_MS=8000
APP_PORT=3000 WSOS_INIT="/bin/bun /app/load.js" WSOS_TLS_INIT=/bin/wsos-tls start_server lost-request
app_port=$((HOST_PORT + 2))
for ((i = 0; i < 120; i++)); do
    curl --silent --fail --max-time 5 "http://127.0.0.1:$app_port/" >/dev/null && break
    sleep 1
done
https=(curl --silent --max-time 40 --cacert "$secrets/tls/cert.pem" --resolve "wsos.test:$((HOST_PORT + 3)):127.0.0.1")
base=https://wsos.test:$((HOST_PORT + 3))
for ((i = 0; i < 120; i++)); do
    "${https[@]}" --fail "$base/" >/dev/null && break
    sleep 1
done
# Через канал терминатора: ядро сбрасывает канал, клиент получает отказ.
since=$SECONDS
code=$("${https[@]}" --output /dev/null -w '%{http_code}' "$base/test/lose-http" || true)
took=$((SECONDS - since))
[[ $code == 502 || $code == 000 ]] && ((took >= 5 && took < 20)) || fail "HTTPS: код $code через $took с"
[[ $(metric gw_http_lost) == 1 && $(metric gw_inflight) == 0 ]] || fail "HTTPS: место не вернулось"
"${https[@]}" --fail "$base/" >/dev/null || fail "HTTPS после забытого запроса"
echo "ok   HTTPS: забытый запрос — код $code через $took с"
python3 -I - "$app_port" "$url/metrics" <<'PY' || fail "забытый запрос"
import socket, sys, time, urllib.request
port, metrics = int(sys.argv[1]), sys.argv[2]

def metric(name):
    text = urllib.request.urlopen(metrics, timeout=20).read().decode()
    return next(int(l.split()[1]) for l in text.splitlines() if l.startswith(name + " "))

def ask(path):
    s = socket.create_connection(("127.0.0.1", port), timeout=40)
    s.sendall(f"GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
    return s

def status(s):
    """Код ответа, 0 — соединение оборвано."""
    try:
        data = s.recv(65536)
    except ConnectionError:
        return 0
    return int(data.split()[1]) if data else 0

def until(what, check, seconds=30):
    late = time.time() + seconds
    while not check():
        assert time.time() < late, what
        time.sleep(0.3)

kept = ask("/")
assert status(kept) == 200
ws = socket.create_connection(("127.0.0.1", port), timeout=20)
ws.sendall(b"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
           b"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: MDEyMzQ1Njc4OWFiY2RlZg==\r\n\r\n")
assert status(ws) == 101
lost = ask("/test/lose-http")
until("место не занято: проверять нечего", lambda: metric("gw_inflight") == 1, 5)
since = time.time()
assert status(lost) == 0, "на забытый запрос пришёл ответ"
took = time.time() - since
assert 5 < took < 20, f"соединение сброшено через {took:.1f} с"
until("место не вернулось", lambda: metric("gw_inflight") == 0, 5)
assert (metric("gw_http_lost"), metric("gw_http_starts")) == (2, 1)
# Молчал дольше предела, но между запросами.
kept.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
assert status(kept) == 200, "простой принят за забытый запрос"
# Так же долго молчал туннель. Кадр Ping с пустой маской — в ответ Pong.
ws.sendall(b"\x89\x82\0\0\0\0hi")
data = b""
while b"\x8a\x02hi" not in data:
    part = ws.recv(4096)
    assert part, "молчащий WebSocket принят за забытый запрос"
    data += part
for s in [ask("/test/lose-http") for _ in range(6)]:
    assert status(s) == 0
until("процесс не перезапущен", lambda: metric("gw_http_starts") == 2)
until("нет ответа после перезапуска", lambda: status(ask("/")) == 200)
assert (metric("gw_http_lost"), metric("gw_http_hung"), metric("gw_inflight")) == (8, 1, 0)
print(f"забытый запрос сброшен через {took:.1f} с")
PY
# Лог идёт через последовательный порт и отстаёт от ответов.
for ((i = 0; i < 20; i++)); do
    grep -aq "HTTP process forgets requests: killing it" "$log" && break
    sleep 0.5
done
((i < 20)) || fail "в логе нет причины перезапуска"
grep -aq "lock order inversion" "$log" && fail "нарушен порядок замков"
echo "ok   lost-request: место возвращено, после восьми забытых процесс перезапущен"
