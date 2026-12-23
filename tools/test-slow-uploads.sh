#!/usr/bin/env bash
# Медленные загрузки в QEMU: тело запроса идёт от клиента по капле, чуть быстрее
# наименьшей допустимой скорости. Программа в это время ждёт клиента, и такие
# запросы не должны занимать весь предел запросов к ней (`control`,
# `Controller::admit_upload`): раньше, пока они шли, программа для всех
# отвечала 503. У QEMU один адрес клиента, а с адреса — не больше 48 соединений,
# поэтому предел здесь 32; обычный (от 64) занимают два адреса.
#   - пока идут 36 медленных загрузок, короткие запросы отвечают 200;
#   - Bun сам рвёт загрузку медленнее 16 КБ/с через ~10 с; клиенты начинают
#     снова и снова, но экземпляр от этого не перезапускается (раньше — через
#     10 с, на счёт программы шли ошибки, вызванные клиентом);
#   - короткое тело, пришедшее по частям, доходит целиком;
#   - после ухода медленных 40 загрузок сразу доходят целиком.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip slow-uploads: нет $BUN"; exit 0; }
export APP_PORT=3000 MEMORY=2G CPU=max PROFILE=release HOST_PORT=${HOST_PORT:-18890}
mkdir -p out
cat >out/test-slow-uploads.toml <<'TOML'
gateway_limit_max = 32

[program.app]
command = ["/bin/bun", "/app/load.js"]
profile = "bun"
port = 3000
TOML
ROOTFS=$(BUN=$BUN tools/bun-rootfs.sh) MANIFEST=out/test-slow-uploads.toml WSOS_TEST_ROUTES=1 WSOS_TRUST_GATEWAY=1 \
    OUT=out/test-slow-uploads.img tools/build.sh >/dev/null || { echo "FAIL slow-uploads: сборка образа"; exit 1; }
source tools/qemu-server.sh
start_server slow-uploads out/test-slow-uploads.img
trap 'kill $qemu 2>/dev/null || true' EXIT
app=$((HOST_PORT + 2))
for _ in $(seq 180); do curl -sf -o /dev/null --max-time 3 "http://127.0.0.1:$app/" && break; sleep 1; done
python3 -I - "$app" <<'PY' || fail "медленные загрузки"
import collections, hashlib, http.client, os, socket, sys, threading, time
port = int(sys.argv[1])
failed = False

def check(what, ok, detail):
    global failed
    failed |= not ok
    print(("ok  " if ok else "FAIL"), f"slow-uploads: {what}" + ("" if ok else f": {detail}"), flush=True)

def conn(timeout=90):
    return http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)

def post(body):
    c = conn()
    try:
        c.request("POST", "/echo", body)
        r = c.getresponse()
        return r.status if r.read().decode() == f"{len(body)} {hashlib.sha256(body).hexdigest()}\n" else f"bad {r.status}"
    except Exception as e:
        return type(e).__name__

stop = threading.Event()
cuts = []
def slow():
    while not stop.is_set():
        s = socket.create_connection(("127.0.0.1", port), 20)
        try:
            s.sendall(b"POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 1048576\r\n\r\n" + bytes(40_000))
            while not stop.wait(1):
                s.sendall(bytes(3000))
        except OSError:
            cuts.append(1)
        s.close()

drips = [threading.Thread(target=slow) for _ in range(36)]
[t.start() for t in drips]
time.sleep(4)
codes, longest = collections.Counter(), 0
for _ in range(60):
    time.sleep(0.5)
    started = time.monotonic()
    try:
        c = conn(20)
        c.request("GET", "/")
        r = c.getresponse()
        r.read()
        codes[r.status] += 1
    except Exception as e:
        codes[type(e).__name__] += 1
    longest = max(longest, time.monotonic() - started)
print(f"     коды {dict(codes)}, самый долгий {longest:.2f} с")
print(f"     оборвано медленных: {len(cuts)}")
check("короткие запросы во время 36 медленных загрузок", codes == {200: 60}, dict(codes))

s = socket.create_connection(("127.0.0.1", port), 20)
body = os.urandom(3000)
s.sendall(b"POST /echo HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: 3000\r\n\r\n")
for i in range(3):
    s.sendall(body[i * 1000:(i + 1) * 1000])
    time.sleep(0.5)
got = b""
try:
    while part := s.recv(4096):
        got += part
except OSError as e:
    got += type(e).__name__.encode()
check("короткое тело по частям", hashlib.sha256(body).hexdigest().encode() in got, got[:80])
stop.set()
[t.join() for t in drips]
time.sleep(2)
big, results = os.urandom(1 << 20), []
threads = [threading.Thread(target=lambda: results.append(post(big))) for _ in range(40)]
[t.start() for t in threads]
[t.join() for t in threads]
check("40 загрузок по 1 МиБ сразу", results == [200] * 40, collections.Counter(results))
sys.exit(failed)
PY
grep -aq 'restarting the instance' "$log" && fail "медленные клиенты перезапустили программу"
echo "ok   slow-uploads: программа не перезапущена"
grep -aq "EXCEPTION\|panicked" "$log" && fail "ошибка в логе ядра"
exit 0
