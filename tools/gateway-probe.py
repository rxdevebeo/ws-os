"""Проверки входной точки ядра сырыми соединениями (tools/test-gateway.sh).

    python3 -I tools/gateway-probe.py HOST PORT

За портом — userland/js/load.js за входной точкой. Каждая проверка печатает
строку «ok …» или «FAIL …»; код выхода 1, если что-то не прошло.
"""

import hashlib
import json
import socket
import struct
import sys
import time

HOST, PORT = sys.argv[1], int(sys.argv[2])
failed = []


def check(name, cond, detail=""):
    print(("ok   " if cond else "FAIL ") + name + ("" if cond else f": {detail}"))
    if not cond:
        failed.append(name)


def connect(timeout=15):
    s = socket.create_connection((HOST, PORT), timeout=timeout)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return s


def read_response(f):
    """Ответ из файла сокета: (статус, заголовки, тело). Тело — по
    Content-Length, chunked или до закрытия."""
    line = f.readline()
    if not line:
        return None, {}, b""
    status = int(line.split()[1])
    headers = {}
    while True:
        h = f.readline()
        if h in (b"\r\n", b""):
            break
        k, v = h.decode().split(":", 1)
        headers[k.strip().lower()] = v.strip()
    body = b""
    if headers.get("transfer-encoding", "").lower() == "chunked":
        while True:
            size = int(f.readline().split(b";")[0], 16)
            if size == 0:
                while f.readline() not in (b"\r\n", b""):
                    pass
                break
            body += f.read(size)
            f.readline()
    elif "content-length" in headers:
        body = f.read(int(headers["content-length"]))
    elif status >= 200 and status not in (204, 304):
        body = f.read()
    return status, headers, body


def request(raw, timeout=15):
    s = connect(timeout)
    s.sendall(raw)
    f = s.makefile("rb")
    r = read_response(f)
    s.close()
    return r


# Адрес клиента: ставит входная точка, подделка клиента отбрасывается.
status, headers, body = request(
    b"GET /headers HTTP/1.1\r\nHost: t\r\nX-Forwarded-For: 6.6.6.6\r\nX-Real-IP: 6.6.6.6\r\nX-Forwarded-Proto: https\r\n"
    b"Connection: keep-alive, X-Secret\r\nX-Secret: s\r\nKeep-Alive: timeout=9\r\nConnection: close\r\n\r\n"
)
seen = json.loads(body) if status == 200 else {}
check("X-Forwarded-For от ядра", status == 200 and "6.6.6.6" not in seen.get("x-forwarded-for", "6.6.6.6")
      and seen.get("x-forwarded-for", "") != "", f"{status} {seen}")
check("X-Forwarded-Proto от ядра: http", seen.get("x-forwarded-proto") == "http", f"{seen}")
check("hop-by-hop не доходят", not any(k in seen for k in ("x-real-ip", "x-secret", "keep-alive")), f"{seen}")

# Неоднозначные и неверные запросы.
for name, raw, want in [
    ("CL и TE вместе", b"POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400),
    ("два Content-Length", b"POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\nabcd", 400),
    ("голый LF", b"GET / HTTP/1.1\nHost: t\n\n", 400),
    ("абсолютный URI", b"GET http://evil/ HTTP/1.1\r\nHost: t\r\n\r\n", 400),
    ("TE с пустым элементом", b"POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked,\r\n\r\n0\r\n\r\n", 400),
    ("TE gzip", b"POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: gzip\r\n\r\n", 501),
    ("без Host", b"GET / HTTP/1.1\r\n\r\n", 400),
    *((f"Host «{h}»", b"GET / HTTP/1.1\r\nHost: %s\r\n\r\n" % h.encode(), 400)
      for h in ("", "x y", "%", "x/y", "user@host", "a:65536", "1.2.3.999", "[::1")),
    ("Host с портом", b"GET / HTTP/1.1\r\nHost: [2001:db8::1]:3000\r\nConnection: close\r\n\r\n", 200),
    ("HTTP/1.0 без Host", b"GET / HTTP/1.0\r\n\r\n", 200),
    ("длинный заголовок", b"GET / HTTP/1.1\r\nHost: t\r\nX-Big: " + b"a" * 17000 + b"\r\n\r\n", 431),
    ("cookie в 12 КиБ", b"GET /headers HTTP/1.1\r\nHost: t\r\nConnection: close\r\nCookie: s=" + b"a" * 12000 + b"\r\n\r\n", 200),
]:
    status, _, _ = request(raw)
    check(f"{name} — {want}", status == want, f"получен {status}")

# Тела запроса: Content-Length и chunked доходят целиком.
data = bytes(range(256)) * 400  # 100 КиБ
digest = hashlib.sha256(data).hexdigest()
status, _, body = request(b"POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(data) + data)
check("тело Content-Length 100 КиБ", body.decode().split() == [str(len(data)), digest], body[:80])
chunks = b"".join(b"%x\r\n" % len(data[i:i + 7000]) + data[i:i + 7000] + b"\r\n" for i in range(0, len(data), 7000))
status, _, body = request(b"POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n" + chunks + b"0\r\n\r\n")
check("тело chunked 100 КиБ", body.decode().split() == [str(len(data)), digest], body[:80])

# Ответ chunked и keep-alive после него; два запроса в одном пакете.
s = connect()
f = s.makefile("rb")
s.sendall(b"GET /stream?n=20 HTTP/1.1\r\nHost: t\r\n\r\n")
status, headers, body = read_response(f)
check("ответ chunked целиком", status == 200 and body.count(b"part ") == 20, f"{status} {headers} {body[:60]}")
check("keep-alive после chunked", headers.get("connection") == "keep-alive", headers)
s.sendall(b"GET / HTTP/1.1\r\nHost: t\r\n\r\nGET /headers HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
a = read_response(f)
b = read_response(f)
check("два запроса в одном пакете", a[0] == 200 and b[0] == 200 and b"ok #" in a[2] and b"host" in b[2], (a[0], b[0]))
s.close()

# Expect: 100-continue: входная точка отвечает сама.
s = connect()
s.sendall(b"POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 3\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n")
f = s.makefile("rb")
cont = f.readline()
f.readline()
s.sendall(b"abc")
status, _, body = read_response(f)
check("Expect: 100-continue", cont.startswith(b"HTTP/1.1 100") and status == 200 and body.startswith(b"3 "), (cont, status, body))
s.close()

# Молчащие клиенты (начало заголовка и тишина) занимают обработчики и
# очередь (с одного адреса — не больше 48 соединений); честный запрос проходит раньше тайм-аута заголовков (5 с): молчащие
# дольше секунды уступают место ждущим (вытеснение, находка 10).
# Подключаются параллельно: по одному через NAT QEMU (slirp) 56 соединений
# занимали до 20 с, первые молчащие успевали уйти по тайм-ауту заголовков
# (5 с), и вытеснять было некого.
def silent():
    try:
        s = connect(30)
        s.sendall(b"GET / HTTP/1.1\r\nHost: t\r\n")
        return s
    except OSError:
        return None
import concurrent.futures
t0 = time.monotonic()
with concurrent.futures.ThreadPoolExecutor(56) as pool:
    slow = [s for s in pool.map(lambda _: silent(), range(56)) if s]
connect_s = time.monotonic() - t0
time.sleep(1.5)
# Сколько обработчиков заняли молчащие (диагностика: без давления вытеснять
# некого).
METRICS = sys.argv[3] if len(sys.argv) > 3 else None
# Мест туннелей WebSocket (половина обработчиков) — проверка вытеснения.
WS_SLOTS = int(sys.argv[4]) if len(sys.argv) > 4 else 0
def gauge(name):
    import urllib.request
    body = urllib.request.urlopen(METRICS, timeout=5).read().decode()
    return next((int(l.split()[1]) for l in body.splitlines() if l.split()[:1] == [name]), -1)
if METRICS:
    print(f"     молчащих соединений у хоста {len(slow)} за {connect_s:.1f} с, gw_active {gauge('gw_active')}, conn_evicted {gauge('conn_evicted')}")
start = time.monotonic()
ok = 0
for _ in range(5):
    try:
        status, _, _ = request(b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", timeout=20)
        ok += status == 200
    except OSError:
        pass
elapsed = time.monotonic() - start
for s in slow:
    s.close()
check(f"честные запросы при 56 молчащих ({elapsed:.1f} с)", ok == 5 and elapsed < 3.0, f"прошло {ok} из 5 за {elapsed:.1f} с")

# WebSocket: 101 с верным Sec-WebSocket-Accept, приветствие программы сразу
# после 101 (в том же сегменте), эхо текста и 64 КиБ двоичных данных, туннель
# переживает простой дольше порога вытеснения; после закрытия место
# туннеля свободно.
import base64, os
def ws_frame(opcode, payload):
    mask = os.urandom(4)
    n = len(payload)
    head = bytes([0x80 | opcode])
    if n < 126:
        head += bytes([0x80 | n])
    elif n < 65536:
        head += bytes([0x80 | 126]) + struct.pack(">H", n)
    else:
        head += bytes([0x80 | 127]) + struct.pack(">Q", n)
    return head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
def ws_read(f):
    b0, b1 = f.read(2)
    n = b1 & 0x7F
    if n == 126:
        n = struct.unpack(">H", f.read(2))[0]
    elif n == 127:
        n = struct.unpack(">Q", f.read(8))[0]
    return b0 & 0x0F, f.read(n)
key = base64.b64encode(os.urandom(16)).decode()
s = connect()
s.sendall(("GET /ws HTTP/1.1\r\nHost: t\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
           f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
f = s.makefile("rb")
status_line = f.readline()
hdrs = {}
while (line := f.readline()) not in (b"\r\n", b""):
    k, _, v = line.decode().partition(":")
    hdrs[k.strip().lower()] = v.strip()
want = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
check("WebSocket: 101 и Sec-WebSocket-Accept", b" 101 " in status_line and hdrs.get("sec-websocket-accept") == want
      and hdrs.get("upgrade", "").lower() == "websocket", f"{status_line} {hdrs}")
hello = ws_read(f)
s.sendall(ws_frame(1, b"echo-text"))
echo = ws_read(f)
blob = os.urandom(65536)
s.sendall(ws_frame(2, blob))
got = ws_read(f)
check("WebSocket: приветствие, эхо текста и 64 КиБ", hello == (1, b"hello") and echo == (1, b"echo-text")
      and got == (2, blob), f"{hello} {echo} {len(got[1])}")
if METRICS:
    check("WebSocket: туннель учтён", gauge("gw_websockets") == 1, gauge("gw_websockets"))
time.sleep(2.5)
s.sendall(ws_frame(1, b"after-idle"))
check("WebSocket: после простоя 2,5 с туннель жив", ws_read(f) == (1, b"after-idle"))
status, _, _ = request(b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
check("обычный запрос рядом с туннелем", status == 200, status)
s.sendall(ws_frame(8, b""))
try:
    ws_read(f)
except Exception:
    pass
s.close()
time.sleep(1.0)
if METRICS:
    check("WebSocket: после закрытия место свободно", gauge("gw_websockets") == 0, gauge("gw_websockets"))
# Все места туннелей заняты молчащими (половина обработчиков): новый
# WebSocket сразу — 503; когда молчащие молчат дольше 30 с — новый вытесняет
# дольше всех молчащий и получает 101 (gw_websocket_evicted).
def ws_open():
    s = connect(60)
    k = base64.b64encode(os.urandom(16)).decode()
    s.sendall(("GET /ws HTTP/1.1\r\nHost: t\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               f"Sec-WebSocket-Key: {k}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
    f = s.makefile("rb")
    line = f.readline()
    while f.readline() not in (b"\r\n", b""):
        pass
    return s, f, line
if METRICS and WS_SLOTS:
    held = []
    for _ in range(WS_SLOTS):
        s, f, line = ws_open()
        held.append((s, f, line))
    check(f"WebSocket: {WS_SLOTS} молчащих туннелей заняли места",
          all(b" 101 " in line for _, _, line in held) and gauge("gw_websockets") == WS_SLOTS,
          f"{[l for _, _, l in held if b' 101 ' not in l]} {gauge('gw_websockets')}")
    s, f, line = ws_open()
    check("WebSocket: мест нет, молчащие свежие — 503", b" 503 " in line, line)
    s.close()
    time.sleep(31)
    before = gauge("gw_websocket_evicted")
    s, f, line = ws_open()
    hello = ws_read(f) if b" 101 " in line else None
    check("WebSocket: молчащий 30 с вытеснен, новый получил 101",
          b" 101 " in line and hello == (1, b"hello") and gauge("gw_websocket_evicted") == before + 1,
          f"{line} {gauge('gw_websocket_evicted') - before}")
    closed = 0
    for hs, hf, _ in held:
        hs.settimeout(0.5)
        try:
            ws_read(hf)  # приветствие программы
        except (OSError, ValueError):
            pass
        try:
            closed += hf.read(1) == b""  # живой туннель молчит до тайм-аута
        except TimeoutError:
            pass
        except OSError:
            closed += 1
    check("WebSocket: вытеснено ровно одно соединение", closed == 1, closed)
    # Сокет закрывается, только когда закрыт и его makefile.
    for hs, hf, _ in held + [(s, f, None)]:
        hf.close()
        hs.close()
    time.sleep(1.0)
    check("WebSocket: после вытеснения места свободны", gauge("gw_websockets") == 0, gauge("gw_websockets"))
status, _, _ = request(b"GET /ws HTTP/1.1\r\nHost: t\r\nUpgrade: h2c\r\nConnection: Upgrade\r\n\r\n")
check("Upgrade: h2c — 501", status == 501, status)

# Брошенные запросы: клиент ушёл, пока программа готовит ответ, — входная
# точка сбрасывает соединение с ней (Bun видит abort у req.signal); ушёл в
# очереди контура — запрос до программы не доходит.
def stats():
    _, _, body = request(b"GET /stats HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
    return json.loads(body)
if METRICS:
    up0, ab0 = gauge("gw_abandoned_upstream"), stats()["aborted"]
    for rst in (False, True):
        s = connect()
        s.sendall(b"GET /work?ms=5000&rst=%d HTTP/1.1\r\nHost: t\r\n\r\n" % rst)
        time.sleep(0.7)
        if rst:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        s.close()
    time.sleep(1.0)
    up1, ab1 = gauge("gw_abandoned_upstream"), stats()["aborted"]
    check("клиент ушёл (FIN и RST) — запрос к программе отменён", up1 - up0 == 2 and ab1 - ab0 == 2,
          f"gw_abandoned_upstream +{up1 - up0}, aborted в Bun +{ab1 - ab0}")

    # Чем кончается запрос: снят в очереди, снят у программы, отказ, ответ.
    ENDS = ("gw_abandoned_queued", "gw_abandoned_upstream", "gw_rejected_queue", "gw_responses")
    seen0, ends0 = gauge("gw_requests"), [gauge(k) for k in ENDS]
    many = []
    for i in range(48):
        s = connect()
        s.sendall(b"POST /work?ms=5000&n=%d HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\n" % i)
        many.append(s)
    # Очередь смотрится сразу: ожидание в ней ограничено (gateway_queue_wait_ms),
    # к фиксированной паузе ждавшие могли уже получить 503.
    queued = inflight = 0
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        queued = gauge("gw_queued")
        if queued > 0:
            inflight = gauge("gw_inflight")
            break
        time.sleep(0.1)
    # С конца: последние ждут в очереди, а закрытие первых (уже у программы)
    # освобождает место, и ждущие успевали пройти к программе раньше, чем
    # ядро замечало их уход.
    for s in reversed(many):
        s.close()
    # На загруженной машине уход замечен не сразу, а часть ждавших до закрытия
    # получила 503 по сроку очереди. Поэтому считается судьба каждого
    # принятого запроса, и только когда новых нет, а очередь пуста.
    deadline, calm, seen = time.monotonic() + 20.0, 0, -1
    while calm < 3 and time.monotonic() < deadline:
        time.sleep(0.2)
        last, seen = seen, gauge("gw_requests") - seen0
        calm = calm + 1 if seen == last and gauge("gw_queued") == gauge("gw_inflight") == 0 else 0
    ends = [gauge(k) - was for k, was in zip(ENDS, ends0)]
    start = time.monotonic()
    status, _, _ = request(b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", timeout=10)
    elapsed = time.monotonic() - start
    check(f"ушедшие из очереди сняты (в очереди было {queued}), следующий запрос — {elapsed:.1f} с",
          queued > 0 and calm >= 3 and ends[0] >= 1 and seen >= queued + inflight and sum(ends) >= seen
          and status == 200 and elapsed < 2.0,
          f"запросов {seen}, у программы было {inflight}, покой {calm >= 3}, "
          f"{dict(zip(ENDS, ends))}, {status}")

# Обзор, третья очередь: тело по байту в секунду — 408 после окна скорости
# (раньше срок был только на каждое чтение, и место держалось без конца).
s = connect(timeout=30)
s.sendall(b"POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n")
start, status = time.time(), None
s.settimeout(1.0)
while time.time() - start < 25:
    try:
        s.sendall(b"x")
        line = s.recv(64)
        if line:
            status = int(line.split()[1])
            break
    except socket.timeout:
        continue
    except OSError:
        break
s.close()
check(f"тело по байту в секунду — 408 ({time.time() - start:.0f} с)", status == 408, status)

# Клиент, который не читает ответ (окно 0): сброс после SEND_STALL_MS, а не
# место входной точки навсегда.
slow0 = gauge("conn_slow")
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
s.connect((HOST, PORT))
s.sendall(b"GET /big?kb=4096 HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
deadline = time.time() + 40
while time.time() < deadline and gauge("conn_slow") == slow0:
    time.sleep(1)
check("клиент не читает ответ — сброшен (conn_slow)", gauge("conn_slow") > slow0, gauge("conn_slow"))
s.close()

# Соединения с программой переиспользуются: последовательные GET и POST с
# телом (Content-Length, тело целиком пришло с заголовком) идут по
# свободному соединению, ответы не путаются и тела доходят целиком.
r0, u0 = gauge("gw_upstream_reused"), gauge("gw_upstream")
bodies = []
for i in range(8):
    method = b"POST" if i == 4 else b"GET"
    extra = b"Content-Length: 0\r\n" if i == 4 else b""
    status, _, body = request(method + b" /work?ms=1&reuse=%d HTTP/1.1\r\nHost: t\r\n" % i + extra + b"Connection: close\r\n\r\n")
    bodies.append((status, body))
# Тело короче сегмента: приходит вместе с заголовком (длинное, не
# пришедшее целиком, идёт по новому соединению — его не повторить).
r_get = gauge("gw_upstream_reused")
posts = []
for i in range(8):
    data = os.urandom(100 + 120 * i)
    status, _, body = request(b"POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(data) + data)
    posts.append(status == 200 and body == b"%d %s\n" % (len(data), hashlib.sha256(data).hexdigest().encode()))
r1, u1 = gauge("gw_upstream_reused"), gauge("gw_upstream")
check("соединения с программой переиспользуются (GET и POST подряд)",
      all(st == 200 and b.startswith(b"work 1 ms") for st, b in bodies) and all(posts) and r_get - r0 >= 5 and r1 - r_get >= 7,
      f"gw_upstream_reused +{r_get - r0} GET, +{r1 - r_get} POST из {u1 - u0}, gw_upstream_idle {gauge('gw_upstream_idle')}, {bodies[:2]}, {posts}")

# HTTP/1.0 (так ходит `ab`): запрос с Host уходит программе как 1.1, и
# соединение с ней переиспользуется; ответ chunked клиенту 1.0 — без
# разметки и без Transfer-Encoding, до закрытия.
r0 = gauge("gw_upstream_reused")
plain = [request(b"GET /work?ms=1&http10=%d HTTP/1.0\r\nHost: t\r\n\r\n" % i) for i in range(6)]
r1 = gauge("gw_upstream_reused")
s = connect()
s.sendall(b"GET /stream?n=3 HTTP/1.0\r\nHost: t\r\nConnection: keep-alive\r\n\r\n")
f = s.makefile("rb")
status, headers, body = read_response(f)
s.close()
check("HTTP/1.0: соединения с программой переиспользуются, chunked — без разметки",
      all(st == 200 and b.startswith(b"work 1 ms") for st, _, b in plain) and r1 - r0 >= 4
      and status == 200 and "transfer-encoding" not in headers and headers.get("connection") == "close"
      and body.count(b"part") == 3 and b"\r\n" not in body,
      f"gw_upstream_reused +{r1 - r0}, {plain[:1]}, stream {status} {headers} {body[:80]!r}")

# Программа завершается (последней): 502. Автомат отключения ошибки с
# одного адреса не открывают (FAILURES С9: один клиент не закрывает
# программу всем) — 503 автомата здесь нет; его открытие проверяют тесты
# `control`. Без манифеста программу никто не перезапускает.
breaker0 = gauge("gw_rejected_breaker")
request(b"GET /exit HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
time.sleep(0.5)
codes = []
for _ in range(12):
    try:
        status, _, _ = request(b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", timeout=10)
        codes.append(status)
    except OSError:
        codes.append(None)
breaker = gauge("gw_rejected_breaker") - breaker0
check("выход программы: 502, автомат от одного адреса не открылся",
      502 in codes and all(s in (502, 200) for s in codes) and breaker == 0, f"{codes}, gw_rejected_breaker +{breaker}")

sys.exit(1 if failed else 0)
