#!/usr/bin/env bash
# Клиенты WebSocket шлют данные и не читают эхо: каналы туннелей вырастают и
# занимают три четверти кучи ядра программы. Ещё один туннель получает 503, а не
# место из последней четверти, страница открывается. Клиенты ушли — новый туннель
# открывается.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip tunnel-heap: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
source tools/qemu-server.sh
mkdir -p out
cat >out/test-tunnel-heap.toml <<'TOML'
[program.app]
command = ["/bin/bun", "/app/load.js"]
profile = "bun"
port = 3000
kernel_heap_kib = 4096
TOML
export ROOTFS=$rootfs MANIFEST=out/test-tunnel-heap.toml MEMORY=2G CPU=max TIMEOUT=600 WSOS_GATEWAY_CONNS=256
APP_PORT=3000 start_server tunnel-heap
app_port=$((HOST_PORT + 2))
for ((i = 0; i < 120; i++)); do
    curl --silent --fail --max-time 5 "http://127.0.0.1:$app_port/" >/dev/null && break
    sleep 1
done
((i < 120)) || fail "программа не отвечает"
python3 -I - "$app_port" <<'PY' || fail "туннели и куча программы"
import socket, struct, sys, threading, time, urllib.request
port = int(sys.argv[1])
# 80 × 24 КиБ и рост 72 × 16 КиБ — ровно 3/4 от 4 МиБ; мест по числу — 85. На
# куче меньше рост раньше остановил бы запас потокам (`budget::spare`).
HELD, FRAME, FRAMES = 80, 60000, 40
enough = threading.Event()

def ws():
    """(сокет, код ответа, данные после заголовков)"""
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    s.settimeout(20)
    s.connect(("127.0.0.1", port))
    s.sendall(b"GET /ws HTTP/1.1\r\nHost: t\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
              b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
    data = b""
    while b"\r\n\r\n" not in data:
        part = s.recv(4096)
        if not part:
            break
        data += part
    return s, data[9:12].decode() or "нет", data.partition(b"\r\n\r\n")[2]

def fill(s):
    frame = b"\x82\xfe" + struct.pack(">H", FRAME) + bytes(4 + FRAME)
    try:
        # Потом — изредка: туннель, молчащий 30 с, уступил бы место.
        while not enough.is_set():
            s.sendall(frame)
            sent[s] += 1
            if sent[s] >= FRAMES:
                enough.wait(1)
    except OSError:
        pass  # назад не читают — отправка может встать

def together(what, items):
    threads = [threading.Thread(target=what, args=(x,), daemon=True) for x in items]
    for t in threads:
        t.start()
    return threads

held = []
for n in range(HELD):
    s, code, _ = ws()
    assert code == "101", f"туннель {n}: {code}"
    held.append(s)
sent = dict.fromkeys(held, 0)
filling = together(fill, held)
t0, code = time.monotonic(), "101"
while code == "101" and time.monotonic() - t0 < 120:
    s, code, _ = ws()
    s.close()
    time.sleep(0.3)
assert code == "503", f"туннели держат 3/4 кучи, а новый получил {code}; кадров {sorted(sent.values())}"
took = time.monotonic() - t0
page = urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=10).status
assert page == 200, f"страница: {page}"
print(f"ok   tunnel-heap: {HELD} туннелей не читают — новый получил 503 через {took:.1f} с, страница открывается")
enough.set()
for s in held:
    s.shutdown(socket.SHUT_RDWR)
for t in filling:
    t.join(30)
t0, code = time.monotonic(), "503"
while code == "503" and time.monotonic() - t0 < 30:
    s, code, rest = ws()
assert code == "101", f"клиенты ушли, а новый туннель получил {code}"
while b"hello" not in rest:
    part = s.recv(4096)
    assert part, "новый туннель закрыт"
    rest += part
print("ok   tunnel-heap: клиенты ушли — новый туннель открылся")
PY
grep -q "EXCEPTION\|panic" "$log" && fail "ошибка в логе ядра"
exit 0
