#!/usr/bin/env python3
"""Время фаз нового соединения HTTPS (медианы, мс): TCP, рукопожатие TLS,
первый байт ответа, остаток ответа до закрытия; затем запрос по готовому
соединению (keep-alive). Сертификат не проверяется — замер, а не проверка.

    https-probe.py [--plain] АДРЕС ПОРТ ИМЯ [ЧИСЛО] [ПУТЬ]

--plain — тот же замер по HTTP без TLS (фаза tls — ноль).

Без зависимостей: запускается на клиенте стенда (tools/aws-https.sh)."""
import socket, ssl, statistics, sys, time

args = sys.argv[1:]
plain = args[:1] == ["--plain"]
args = args[plain:]
host, port, name = args[0], int(args[1]), args[2]
n = int(args[3]) if len(args) > 3 else 50
path = args[4] if len(args) > 4 else "/"
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
ctx.set_alpn_protocols(["http/1.1"])


def wrap(s):
    return s if plain else ctx.wrap_socket(s, server_hostname=name)


def drain(t):
    while True:
        try:
            if not t.recv(65536):
                return
        except (ssl.SSLError, OSError):
            return


phases = {"tcp": [], "tls": [], "ttfb": [], "close": []}
for _ in range(n):
    t0 = time.perf_counter()
    s = socket.create_connection((host, port))
    t1 = time.perf_counter()
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    t = wrap(s)
    t2 = time.perf_counter()
    t.sendall(f"GET {path} HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode())
    t.recv(1)
    t3 = time.perf_counter()
    drain(t)
    t4 = time.perf_counter()
    t.close()
    for k, a, b in (("tcp", t0, t1), ("tls", t1, t2), ("ttfb", t2, t3), ("close", t3, t4)):
        phases[k].append((b - a) * 1000)
line = " ".join(f"{k} {statistics.median(v):.2f}" for k, v in phases.items())

t = wrap(socket.create_connection((host, port)))
t.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
times = []
for _ in range(n):
    t0 = time.perf_counter()
    t.sendall(f"GET {path} HTTP/1.1\r\nHost: {name}\r\n\r\n".encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = t.recv(65536)
        if not chunk:
            sys.exit("соединение закрыто посреди ответа")
        buf += chunk
    head, body = buf.split(b"\r\n\r\n", 1)
    length = next(int(l.split(b":", 1)[1]) for l in head.split(b"\r\n") if l.lower().startswith(b"content-length:"))
    while len(body) < length:
        body += t.recv(65536)
    times.append((time.perf_counter() - t0) * 1000)
print(f"{line} keepalive {statistics.median(times):.2f}")
