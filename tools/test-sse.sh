#!/usr/bin/env bash
# Долгие ответы text/event-stream во входной точке в QEMU:
# Bun (userland/js/load.js, /sse), 32 обработчика — 16 мест долгих.
#   - поток событий не держит предел к программе (gateway_limit_max = 4):
#     при 8 открытых потоках обычный запрос — 200 без очереди;
#   - событие через 70 с тишины доходит (простой долгого — 5 минут, а не
#     60 с ответа);
#   - мест долгих 16 (общие с WebSocket): 17-й поток — 503, обычные запросы
#     — 200; закрытый поток освобождает место (gw_streams_total);
#   - после 30 с тишины новый поток вытесняет старый, и тот закрывается
#     сразу (аудит 2026-12-16, H3).
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip sse: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
source tools/qemu-server.sh
export ROOTFS=$rootfs MEMORY=2G CPU=max TIMEOUT=300 WSOS_GATEWAY_CONNS=32
APP_PORT=3000 WSOS_GATEWAY="gateway_limit_max = 4" WSOS_INIT="/bin/bun /app/load.js" start_server sse
app_port=$((HOST_PORT + 2))
for ((i = 0; i < 120; i++)); do
    curl --silent --fail --max-time 5 "http://127.0.0.1:$app_port/" >/dev/null && break
    sleep 1
done
((i < 120)) || fail "программа не отвечает"
python3 -I - "$app_port" "$url" <<'PY' || fail "сценарий SSE"
import socket, sys, threading, time, urllib.request
port, kernel = int(sys.argv[1]), sys.argv[2]

def metric(name):
    for line in urllib.request.urlopen(f"{kernel}/metrics", timeout=5).read().decode().splitlines():
        k, _, v = line.partition(" ")
        if k == name:
            return int(v)
    return 0

def open_sse(gap, n):
    s = socket.create_connection(("127.0.0.1", port), timeout=120)
    s.sendall(f"GET /sse?gap={gap}&n={n} HTTP/1.1\r\nHost: t\r\n\r\n".encode())
    return s

def read_until(s, marker, limit):
    s.settimeout(limit)
    data = b""
    while marker not in data:
        chunk = s.recv(4096)
        if not chunk:
            break
        data += chunk
    return data

def get(path="/"):
    t0 = time.monotonic()
    try:
        r = urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=10)
        return r.status, time.monotonic() - t0
    except urllib.error.HTTPError as e:
        return e.code, time.monotonic() - t0

total0 = metric("gw_streams_total")
streams = [open_sse(600, 2) for _ in range(8)]
for s in streams:
    head = read_until(s, b"event 0", 10)
    assert b"200" in head.split(b"\r\n")[0] and b"text/event-stream" in head, head[:200]
codes = [get() for _ in range(6)]
assert all(c == 200 and t < 1.5 for c, t in codes), f"при 8 потоках обычные запросы: {codes}"
print(f"ok   sse: 8 потоков при пределе 4 — обычные запросы 200 за {max(t for _, t in codes):.2f} с")

more = [open_sse(600, 2) for _ in range(8)]
for s in more:
    read_until(s, b"event 0", 10)
extra = open_sse(600, 2)
head = read_until(extra, b"\r\n\r\n", 10)
assert head.startswith(b"HTTP/1.1 503"), f"17-й поток: {head[:80]!r}"
assert get()[0] == 200, "обычный запрос при занятых местах"
streams[0].close()
time.sleep(1)
again = open_sse(600, 2)
assert b"event 0" in read_until(again, b"event 0", 10), "место не освободилось"
total = metric("gw_streams_total") - total0
assert total >= 17, f"gw_streams_total +{total}"
print(f"ok   sse: 16 мест долгих — 17-й поток 503, обычные 200, закрытый освобождает место (gw_streams_total +{total})")
# Аудит 2026-12-16, H3: вытесненный поток закрывается сразу, а не после
# 5 минут простоя (он держал обработчик вне счёта мест).
time.sleep(32)
newcomer = open_sse(600, 2)
assert b"event 0" in read_until(newcomer, b"event 0", 10), "место не вытеснено после 30 с тишины"
t0 = time.monotonic()
closed = None
for s in streams[1:] + more + [again]:
    s.setblocking(False)
while closed is None and time.monotonic() - t0 < 10:
    for s in streams[1:] + more + [again]:
        try:
            if s.recv(4096) == b"":
                closed = s
                break
        except BlockingIOError:
            pass
    time.sleep(0.1)
assert closed is not None, "вытесненный поток не закрыт за 10 с"
print(f"ok   sse: вытесненный поток закрыт через {time.monotonic() - t0:.1f} с")
for s in streams[1:] + more + [again, newcomer]:
    s.close()
time.sleep(1)

slow = open_sse(70, 2)
t0 = time.monotonic()
data = read_until(slow, b"event 1", 100)
waited = time.monotonic() - t0
assert b"event 1" in data, f"событие после 70 с тишины не дошло ({waited:.0f} с): {data[-120:]!r}"
print(f"ok   sse: событие после 70 с тишины дошло (простой долгого ответа — 5 минут, а не 60 с)")
PY
grep -q "EXCEPTION\|panic" "$log" && fail "ошибка в логе ядра"
exit 0
