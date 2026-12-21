#!/usr/bin/env python3
"""Проверка HTTP/2 терминатора wsos-tls сырыми кадрами (только stdlib).

    tools/h2-probe.py HOST PORT [сценарий...]

Сценарии (по умолчанию — все, кроме долгого stall): get, malformed, length,
expect, reuse, cancel, refused, rapid-reset, continuation, ping-flood, stall. Каждый печатает строку «ok ...» или
завершает с кодом 1. Сертификат не проверяется (тестовый), имя SNI —
localhost или WSOS_SNI.
"""
import os
import socket
import ssl
import struct
import sys
import time

DATA, HEADERS, PRIORITY, RST, SETTINGS, PUSH, PING, GOAWAY, WINDOW, CONT = range(10)
NAMES = {0: "DATA", 1: "HEADERS", 3: "RST_STREAM", 4: "SETTINGS", 6: "PING", 7: "GOAWAY", 8: "WINDOW_UPDATE"}
PROTOCOL_ERROR, CANCEL, REFUSED, CALM = 0x1, 0x8, 0x7, 0xB
STATIC = {":authority": 1, ":method": 2, ":path": 4, ":scheme": 6, "content-length": 28, "host": 38}


def fail(msg):
    print(f"FAIL {msg}")
    sys.exit(1)


def hint(n, prefix, first=0):
    mask = (1 << prefix) - 1
    if n < mask:
        return bytes([first | n])
    out = [first | mask]
    n -= mask
    while n >= 0x80:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


def hstr(s):
    b = s.encode() if isinstance(s, str) else s
    return hint(len(b), 7) + b


def block(fields):
    """Литералы без индексации, без Хаффмана."""
    out = b""
    for n, v in fields:
        if n in STATIC:
            out += hint(STATIC[n], 4) + hstr(v)
        else:
            out += b"\x00" + hstr(n) + hstr(v)
    return out


def frame(kind, flags, sid, payload=b""):
    return struct.pack(">I", len(payload))[1:] + bytes([kind, flags]) + struct.pack(">I", sid) + payload


def req(path, method="GET", extra=()):
    authority = os.environ.get("WSOS_AUTHORITY", "localhost")
    return [(":method", method), (":scheme", "https"), (":authority", authority), (":path", path), *extra]


class Conn:
    def __init__(self, host, port):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["h2"])
        raw = socket.create_connection((host, port), timeout=20)
        self.s = ctx.wrap_socket(raw, server_hostname=os.environ.get("WSOS_SNI", "localhost"))
        if self.s.selected_alpn_protocol() != "h2":
            fail(f"ALPN: {self.s.selected_alpn_protocol()}")
        self.buf = b""
        self.s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(SETTINGS, 0, 0))

    def send(self, data):
        try:
            self.s.sendall(data)
        except OSError:
            pass

    def read(self, timeout=20):
        """Следующий кадр или None (соединение закрыто или тишина)."""
        self.s.settimeout(timeout)
        while len(self.buf) < 9 or len(self.buf) < 9 + int.from_bytes(self.buf[:3], "big"):
            try:
                d = self.s.recv(65536)
            except (TimeoutError, socket.timeout, ssl.SSLError, OSError):
                return None
            if not d:
                return None
            self.buf += d
        n = int.from_bytes(self.buf[:3], "big")
        kind, flags, sid = self.buf[3], self.buf[4], int.from_bytes(self.buf[5:9], "big") & 0x7FFFFFFF
        payload = self.buf[9 : 9 + n]
        self.buf = self.buf[9 + n :]
        if kind == SETTINGS and not flags & 1:
            self.send(frame(SETTINGS, 1, 0))
        if kind == PING and not flags & 1:
            self.send(frame(PING, 1, 0, payload))
        return kind, flags, sid, payload

    def until(self, pred, timeout=20):
        end = time.time() + timeout
        seen = []
        while time.time() < end:
            f = self.read(max(0.1, end - time.time()))
            if f is None:
                return None, seen
            seen.append(f)
            if pred(f):
                return f, seen
        return None, seen

    def response(self, sid, timeout=30):
        """Ответ потока: (статус, тело) или ('RST', код)."""
        status, body = None, b""
        end = time.time() + timeout
        while time.time() < end:
            f = self.read(max(0.1, end - time.time()))
            if f is None:
                fail(f"stream {sid}: no response")
            kind, flags, fsid, p = f
            if fsid != sid:
                continue
            if kind == RST:
                return "RST", int.from_bytes(p[:4], "big")
            if kind == HEADERS:
                status = status_of(p)
            if kind == DATA:
                body += p
                if p:
                    self.send(frame(WINDOW, 0, 0, struct.pack(">I", len(p))) + frame(WINDOW, 0, sid, struct.pack(">I", len(p))))
            if flags & 1 and kind in (HEADERS, DATA):
                return status, body
        fail(f"stream {sid}: timeout")


def status_of(block):
    # Ответы терминатора: :status индексом (8..14) или литералом с именем 8.
    b = block[0]
    if b & 0x80:
        return {8: 200, 9: 204, 10: 206, 11: 304, 12: 400, 13: 404, 14: 500}.get(b & 0x7F)
    if b == 0x08:
        return int(block[2 : 2 + block[1]])
    return None


def goaway(c):
    f, seen = c.until(lambda f: f[0] == GOAWAY)
    if f is None:
        return None
    return int.from_bytes(f[3][4:8], "big")


def s_get(host, port):
    c = Conn(host, port)
    c.send(frame(HEADERS, 5, 1, block(req("/"))))
    st, body = c.response(1)
    if st != 200:
        fail(f"get: {st} {body[:80]!r}")
    c.send(frame(HEADERS, 4, 3, block(req("/", "POST", [("content-length", "5")]))) + frame(DATA, 1, 3, b"hello"))
    st, _ = c.response(3)
    if st not in (200, 404, 405):
        fail(f"post: {st}")
    print(f"ok   get: 200 по HTTP/2, POST с телом — {st}")


def s_malformed(host, port):
    c = Conn(host, port)
    cases = [
        [("x-a", "a\r\nx-injected: 1")],
        [("X-Upper", "1")],
        [("transfer-encoding", "chunked")],
        [("connection", "keep-alive")],
        [("te", "gzip")],
        [("host", "evil.example")],
        [("x-a", " lead")],
    ]
    sid = 1
    for extra in cases:
        c.send(frame(HEADERS, 5, sid, block(req("/", extra=extra))))
        r = c.response(sid)
        if r != ("RST", PROTOCOL_ERROR):
            fail(f"malformed {extra}: {r}")
        sid += 2
    c.send(frame(HEADERS, 5, sid, block(req("/"))))
    if c.response(sid)[0] != 200:
        fail("malformed: соединение не пережило отказов")
    print(f"ok   malformed: {len(cases)} запросов — RST_STREAM(PROTOCOL_ERROR), соединение живо")


def s_length(host, port):
    c = Conn(host, port)
    c.send(frame(HEADERS, 4, 1, block(req("/", "POST", [("content-length", "3")]))) + frame(DATA, 1, 1, b"GET /admin HTTP/1.1\r\n\r\n"))
    r = c.response(1)
    if r != ("RST", PROTOCOL_ERROR):
        fail(f"length: {r}")
    print("ok   content-length меньше DATA (контрабанда при понижении) — RST_STREAM")


def s_expect(host, port):
    # Тело — только после 100 Continue (входная точка отвечает им на Expect).
    c = Conn(host, port)
    c.send(frame(HEADERS, 4, 1, block(req("/echo", "POST", [("content-length", "5"), ("expect", "100-continue")]))))
    f, _ = c.until(lambda f: f[0] == HEADERS and f[2] == 1, timeout=30)
    if f is None or status_of(f[3]) != 100 or f[1] & 1:
        fail(f"expect: нет 100 Continue до тела: {f}")
    c.send(frame(DATA, 1, 1, b"hello"))
    st, body = c.response(1)
    if st != 200:
        fail(f"expect: {st} {body[:80]!r}")
    print("ok   Expect: 100-continue — HEADERS 100 до тела, затем ответ 200")


def s_stall(host, port):
    # Клиент не открывает окно и молчит: поток сбрасывается по сроку (30 с).
    c = Conn(host, port)
    # Окно соединения открыто: закрыто только окно потока.
    c.send(frame(HEADERS, 5, 1, block(req(os.environ.get("WSOS_BIG", "/big?kb=1024")))) + frame(WINDOW, 0, 0, struct.pack(">I", 1 << 24)))
    start = time.time()
    f, _ = c.until(lambda f: f[0] in (RST, GOAWAY), timeout=int(os.environ.get("WSOS_STALL_S", "90")))
    if f is None or f[0] != RST or int.from_bytes(f[3][:4], "big") != CANCEL:
        fail(f"stall: {f}")
    print(f"ok   окно закрыто, клиент молчит — RST_STREAM(CANCEL) через {time.time() - start:.0f} с")


def s_reuse(host, port):
    # Поток за потоком по одному соединению: терминатор отдаёт следующему
    # потоку соединение с входной точкой, где кончился прошлый ответ
    # (keep-alive). Тела разной длины — ответ не должен достаться соседу.
    import hashlib
    c = Conn(host, port)
    sid = 1
    for i in range(12):
        body = (b"reuse-%d-" % i) * (1 + 37 * i)
        if i % 3 == 2:
            c.send(frame(HEADERS, 5, sid, block(req("/", "GET"))))
            st, got = c.response(sid)
            if st != 200:
                fail(f"reuse: GET {i}: {st}")
        else:
            c.send(frame(HEADERS, 4, sid, block(req("/echo", "POST", [("content-length", str(len(body)))]))) + frame(DATA, 1, sid, body))
            st, got = c.response(sid)
            want = b"%d %s\n" % (len(body), hashlib.sha256(body).hexdigest().encode())
            if st != 200 or got != want:
                fail(f"reuse: POST {i}: {st} {got[:80]!r} вместо {want!r}")
        sid += 2
    print("ok   12 запросов подряд одним соединением HTTP/2 — ответы на свои запросы")


def s_cancel(host, port):
    c = Conn(host, port)
    c.send(frame(HEADERS, 5, 1, block(req(os.environ.get("WSOS_SLOW", "/slow")))))
    time.sleep(0.5)
    c.send(frame(RST, 0, 1, struct.pack(">I", CANCEL)))
    c.send(frame(HEADERS, 5, 3, block(req("/"))))
    if c.response(3)[0] != 200:
        fail("cancel: соединение после отмены")
    print("ok   отмена потока клиентом: соединение работает дальше")


def s_refused(host, port):
    c = Conn(host, port)
    slow = os.environ.get("WSOS_SLOW", "/slow")
    out = b"".join(frame(HEADERS, 5, 1 + 2 * i, block(req(slow))) for i in range(49))
    c.send(out)
    f, _ = c.until(lambda f: f[0] == RST and f[2] == 97, timeout=10)
    if f is None or int.from_bytes(f[3][:4], "big") != REFUSED:
        fail(f"refused: {f}")
    print("ok   49-й поток при пределе 48 — REFUSED_STREAM")


def s_rapid_reset(host, port):
    c = Conn(host, port)
    out = b""
    for i in range(2000):
        sid = 1 + 2 * i
        out += frame(HEADERS, 5, sid, block(req("/"))) + frame(RST, 0, sid, struct.pack(">I", CANCEL))
    c.send(out)
    code = goaway(c)
    if code != CALM:
        fail(f"rapid reset: GOAWAY {code}")
    print("ok   rapid reset (CVE-2023-44487) — GOAWAY(ENHANCE_YOUR_CALM)")


def s_continuation(host, port):
    c = Conn(host, port)
    out = frame(HEADERS, 0, 1, block(req("/"))[:4])
    out += b"".join(frame(CONT, 0, 1, b"\x00" * 1024) for _ in range(100))
    c.send(out)
    code = goaway(c)
    if code != CALM:
        fail(f"continuation: GOAWAY {code}")
    print("ok   поток CONTINUATION (CVE-2024-27316) — GOAWAY(ENHANCE_YOUR_CALM)")


def s_ping_flood(host, port):
    c = Conn(host, port)
    c.send(frame(PING, 0, 0, b"12345678") * 5000)
    code = goaway(c)
    if code != CALM:
        fail(f"ping flood: GOAWAY {code}")
    print("ok   поток PING (CVE-2019-9512) — GOAWAY(ENHANCE_YOUR_CALM)")


SCENARIOS = {
    "get": s_get,
    "malformed": s_malformed,
    "length": s_length,
    "expect": s_expect,
    "reuse": s_reuse,
    "cancel": s_cancel,
    "refused": s_refused,
    "rapid-reset": s_rapid_reset,
    "continuation": s_continuation,
    "ping-flood": s_ping_flood,
    "stall": s_stall,
}

if __name__ == "__main__":
    host, port = sys.argv[1], int(sys.argv[2])
    for name in sys.argv[3:] or [n for n in SCENARIOS if n != "stall"]:
        SCENARIOS[name](host, port)
