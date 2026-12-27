#!/usr/bin/env python3
"""Фаззер протокола входной точки ядра и сервера ядра на :8080 (picoserve) —
живого ядра в QEMU (tools/test-gateway-fuzz.sh), а не одного разбора:
автомат соединения целиком — keep-alive, конвейер, Upgrade и туннель,
Expect, тела Content-Length и chunked, кэш, отмена, уход клиента на любом
байте (FIN, RST, полузакрытие), запросы по кускам.

Запросы строятся по грамматике (методы, цели, версии, заголовки, кадрирование
тела) и портятся побайтно. Ошибка ядра здесь — перезагрузка машины: тест
ловит её по выходу QEMU (-no-reboot) и по живости /healthz.

    tools/gateway-fuzz.py HOST ПОРТ_ВХОДА ПОРТ_8080 [СЕКУНД [ЗЕРНО [ПОТОКОВ]]]

Выход 0 — ядро отвечало до конца; 1 — перестало отвечать (зерно — в выводе).
"""
import collections
import os
import random
import socket
import struct
import sys
import threading
import time

HOST = sys.argv[1]
GATEWAY = int(sys.argv[2])
KERNEL = int(sys.argv[3])
SECONDS = float(sys.argv[4]) if len(sys.argv) > 4 else 60
SEED = int(sys.argv[5]) if len(sys.argv) > 5 else random.SystemRandom().randrange(1 << 32)
THREADS = int(sys.argv[6]) if len(sys.argv) > 6 else 8

stats = collections.Counter()
stats_lock = threading.Lock()
stop = threading.Event()


def count(key, n=1):
    with stats_lock:
        stats[key] += n


METHODS = [b"GET"] * 6 + [b"POST"] * 4 + [b"HEAD", b"PUT", b"DELETE", b"OPTIONS", b"PATCH", b"CONNECT",
                          b"TRACE", b"PRI", b"get", b"G\x00T", b"GET ", b"X" * 40, b""]
TARGETS = [b"/", b"/echo", b"/big?kb=64", b"/stream", b"/work?ms=30", b"/cached", b"/ws", b"/whoami",
           b"/vary", b"/private", b"/cookie", b"/headers", b"/hash", b"/healthz", b"/.wsos/healthz", b"/.wsos/alive",
           b"/metrics", b"*", b"http://t/", b"https://t:443/x", b"//x", b"/%2e%2e/%2e%2e/", b"/../../etc/passwd",
           b"/%", b"/%zz", b"/%00", b"/\x7f", b"/a b", b"/?q=\xff", b"/" + b"a" * 2000, b"/?" + b"q" * 9000, b""]
VERSIONS = [b"HTTP/1.1"] * 8 + [b"HTTP/1.0"] * 2 + [b"HTTP/2.0", b"HTTP/1.2", b"HTTP/0.9", b"http/1.1",
                                                     b"HTTP/1.1 ", b"HTTP/11", b""]
HOSTS = [b"t", b"t:3000", b"", b"a" * 300, b"t, u", b"[::1]", b"t\x00", b"localhost:99999"]
EXTRA = [
    (b"Connection", [b"keep-alive", b"close", b"upgrade", b"Upgrade, keep-alive", b"TE", b"x-hop"]),
    (b"Upgrade", [b"websocket", b"h2c", b"WebSocket", b"websocket, h2c", b""]),
    (b"Sec-WebSocket-Key", [b"dGhlIHNhbXBsZSBub25jZQ==", b"", b"!"]),
    (b"Sec-WebSocket-Version", [b"13", b"8", b""]),
    (b"Expect", [b"100-continue", b"100-Continue", b"200-ok"]),
    (b"Accept-Encoding", [b"gzip", b"*", b"identity;q=0"]),
    (b"Cookie", [b"a=1", b"a=" + b"x" * 4000]),
    (b"X-Forwarded-For", [b"1.2.3.4", b"127.0.0.1", b"x"]),
    (b"X-WSOS-Deadline", [b"0", b"1", b"99999999999999999999", b"-1"]),
    (b"Proxy", [b"http://evil"]),
    (b"Cache-Control", [b"no-cache", b"max-age=0", b"only-if-cached"]),
    (b"If-None-Match", [b"*", b"\"x\""]),
    (b"Range", [b"bytes=0-1", b"bytes=-1", b"bytes=9-1"]),
    (b"Forwarded", [b"for=1.2.3.4"]),
    (b"Te", [b"trailers", b"chunked"]),
    (b"X" * 200, [b"y"]),
    (b"Bad Name", [b"v"]),
    (b"", [b"v"]),
]


def mutate(rng, data):
    """Побайтная порча: замена, вставка, удаление, повтор куска."""
    data = bytearray(data)
    for _ in range(rng.randint(1, 4)):
        if not data:
            break
        i = rng.randrange(len(data))
        op = rng.randrange(5)
        if op == 0:
            data[i] = rng.randrange(256)
        elif op == 1:
            data.insert(i, rng.choice(b"\r\n\x00 :;,\t\x80\xff0123456789abcdefABCDEF"))
        elif op == 2:
            del data[i]
        elif op == 3:
            j = min(len(data), i + rng.randint(1, 32))
            data[i:i] = data[i:j] * rng.randint(1, 8)
        else:
            j = min(len(data), i + rng.randint(1, 64))
            del data[i:j]
    return bytes(data)


def chunked(rng, body, valid=False):
    out = b""
    rest = body
    while rest:
        n = rng.randint(1, max(1, len(rest)))
        size = b"%x" % n
        if not valid and rng.random() < 0.1:
            size = rng.choice([b"ffffffffffffffff", b"-1", b"0x10", b"", b"1;ext=" + b"e" * 100, b" 5", b"1" * 40])
        out += size + b"\r\n" + rest[:n] + b"\r\n"
        rest = rest[n:]
    out += b"0\r\n"
    if rng.random() < 0.2:
        out += b"X-Trailer: t\r\n"
    return out + b"\r\n"


CLEAN_TARGETS = [b"/", b"/echo", b"/big?kb=64", b"/stream", b"/work?ms=30", b"/cached", b"/whoami", b"/vary",
                 b"/private", b"/cookie", b"/headers", b"/.wsos/healthz"]
WS_UPGRADE = [b"Upgrade: websocket", b"Connection: Upgrade", b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
              b"Sec-WebSocket-Version: 13"]


def request(rng):
    """Запрос по грамматике; возвращает байты и путь. Треть — чистые
    (верные заголовок и кадрирование): иначе почти всё отвергает разбор, и
    до keep-alive, кэша, программы и туннелей фаззер не доходит."""
    kind = rng.random()
    if kind < 0.08:
        return b"GET /ws HTTP/1.1\r\nHost: t\r\n" + b"\r\n".join(WS_UPGRADE) + b"\r\n\r\n", b"/ws"
    clean = kind < 0.35
    method = rng.choice([b"GET", b"GET", b"POST", b"HEAD"]) if clean else rng.choice(METHODS)
    target = rng.choice(CLEAN_TARGETS) if clean else rng.choice(TARGETS)
    lines = [method + b" " + target + b" " + (b"HTTP/1.1" if clean else rng.choice(VERSIONS))]
    if clean or rng.random() < 0.95:
        lines.append(b"Host: " + (b"t" if clean else rng.choice(HOSTS)))
    if not clean and rng.random() < 0.05:
        lines.append(b"Host: t")
    for name, values in rng.sample(EXTRA[:14] if clean else EXTRA, rng.randint(0, 2 if clean else 5)):
        if clean and name in (b"Upgrade", b"Connection", b"Sec-WebSocket-Key", b"Sec-WebSocket-Version"):
            continue
        lines.append(name + b": " + rng.choice(values))
    if target == b"/ws" and rng.random() < 0.7:
        lines += WS_UPGRADE
    body = b""
    framing = rng.choice(["none"] * 3 + ["length", "length", "chunked", "chunked", "both", "badlength", "two"])
    if clean:
        framing = rng.choice(["none", "length", "chunked"]) if method == b"POST" else "none"
    if framing != "none" or method in (b"POST", b"PUT", b"PATCH"):
        body = os.urandom(rng.choice([0, 1, 10, 1000, 70000]))
    if framing == "length":
        lines.append(b"Content-Length: %d" % len(body))
    elif framing == "chunked":
        lines.append(b"Transfer-Encoding: chunked")
        body = chunked(rng, body, clean)
    elif framing == "both":
        lines += [b"Content-Length: %d" % len(body), b"Transfer-Encoding: chunked"]
    elif framing == "badlength":
        lines.append(b"Content-Length: " + rng.choice([b"-1", b"1e3", b"99999999999999999999", b"", b"0x10",
                                                       b"%d" % (len(body) + 5), b"%d" % max(0, len(body) - 5)]))
    elif framing == "two":
        lines += [b"Content-Length: %d" % len(body), b"Content-Length: %d" % (len(body) + 1)]
    sep = b"\r\n" if clean else rng.choice([b"\r\n"] * 12 + [b"\n", b"\r", b"\r\r\n"])
    if not clean and rng.random() < 0.03:
        lines.insert(rng.randrange(1, len(lines) + 1), b" folded")
    raw = sep.join(lines) + sep + sep + body
    if not clean and rng.random() < 0.15:
        raw = mutate(rng, raw)
    return raw, target


def ws_frame(rng):
    op = rng.choice([1, 2, 8, 9, 10, 0, 3, 15])
    payload = os.urandom(rng.choice([0, 5, 125, 126, 300, 70000]))
    head = bytes([(0x80 if rng.random() < 0.9 else 0) | op])
    n = len(payload)
    masked = 0x80 if rng.random() < 0.9 else 0
    if n < 126:
        head += bytes([masked | n])
    elif n < 65536:
        head += bytes([masked | 126]) + struct.pack(">H", n)
    else:
        head += bytes([masked | 127]) + struct.pack(">Q", n)
    if masked:
        head += os.urandom(4)
    frame = head + payload
    return mutate(rng, frame) if rng.random() < 0.1 else frame


def send(rng, s, data):
    """По кускам, иногда с паузами (разные границы сегментов)."""
    while data:
        n = len(data) if rng.random() < 0.6 else rng.randint(1, max(1, min(len(data), 64)))
        s.sendall(data[:n])
        data = data[n:]
        if data and rng.random() < 0.1:
            time.sleep(rng.random() * 0.05)


def drain(s, rng, limit):
    """Читает ответ (не дольше limit с); статус первой строки — в счётчики."""
    s.settimeout(limit)
    got = b""
    try:
        while len(got) < 1 << 20:
            chunk = s.recv(65536)
            if not chunk:
                break
            got += chunk
            if rng.random() < 0.3:
                break
    except OSError:
        pass
    if got.startswith(b"HTTP/"):
        count("status " + got[9:12].decode(errors="replace"))
    return got


def connection(rng, port):
    s = socket.create_connection((HOST, port), timeout=5)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    try:
        for _ in range(rng.randint(1, 5)):
            raw, target = request(rng)
            count("requests")
            if rng.random() < 0.3:
                # Конвейер: несколько запросов подряд, ответы потом.
                raw += b"".join(request(rng)[0] for _ in range(rng.randint(1, 4)))
            cut = rng.random()
            if cut < 0.08:
                # Уход посреди запроса: FIN или RST.
                send(rng, s, raw[: rng.randrange(len(raw) + 1)])
                if rng.random() < 0.5:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    count("rst")
                return
            send(rng, s, raw)
            if cut < 0.12:
                s.shutdown(socket.SHUT_WR)
                count("half-close")
            got = drain(s, rng, rng.choice([0.05, 0.5, 2.0]))
            if b" 101 " in got[:16]:
                count("websocket")
                for _ in range(rng.randint(0, 6)):
                    send(rng, s, ws_frame(rng))
                    drain(s, rng, 0.2)
                return
            if not got or rng.random() < 0.1:
                return
    finally:
        s.close()


def worker(n):
    rng = random.Random(SEED * 1000 + n)
    while not stop.is_set():
        port = KERNEL if rng.random() < 0.25 else GATEWAY
        try:
            connection(rng, port)
            count("connections")
        except OSError as e:
            count("os " + type(e).__name__)


def alive():
    """Ядро отвечает: /healthz сервера ядра (:8080)."""
    for _ in range(3):
        try:
            s = socket.create_connection((HOST, KERNEL), timeout=10)
            s.settimeout(10)
            s.sendall(b"GET /healthz HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
            if s.recv(64).startswith(b"HTTP/1.1 200"):
                s.close()
                return True
            s.close()
        except OSError:
            pass
        time.sleep(1)
    return False


print(f"gateway-fuzz: зерно {SEED}, потоков {THREADS}, {SECONDS:.0f} с", flush=True)
threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(THREADS)]
for t in threads:
    t.start()
end = time.monotonic() + SECONDS
ok = True
while time.monotonic() < end:
    time.sleep(min(5, max(0, end - time.monotonic())))
    if not alive():
        ok = False
        break
stop.set()
for t in threads:
    t.join(timeout=15)
with stats_lock:
    summary = ", ".join(f"{k} {v}" for k, v in sorted(stats.items()))
print(f"gateway-fuzz: {summary}", flush=True)
if not ok:
    print(f"gateway-fuzz: ядро перестало отвечать (зерно {SEED})", flush=True)
sys.exit(0 if ok else 1)
