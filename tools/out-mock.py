#!/usr/bin/env python3
"""Получатели для tools/test-out.sh и tools/test-broker.sh.

    out-mock.py АДРЕС:ПОРТ[,АДРЕС:ПОРТ…] OUTDIR

HTTPS с ключом и сертификатом OUTDIR/server.pem. Каждый запрос — строка JSON
в OUTDIR/requests, вместо тела больше 1 МиБ — sha256 файла
из формы. /v1/echo возвращает заголовки запроса, как отладочный адрес.
/v1/stream шлёт событие, через 3 секунды — второе. /token выдаёт токен по
запросу, подписанному ключом OUTDIR/account.pub. /bucket/… — хранилище с
подписью AWS SigV4, ключ — в OUTDIR/aws_key. /go/ХОСТ/ПУТЬ перенаправляет на https://ХОСТ/ПУТЬ. /live — WebSocket: каждое
сообщение — тоже строка в OUTDIR/requests, ответ — его op; на op 5 — 300 КБ, на
op 9 — присланное целиком. `client` — имя из сертификата клиента. Пока есть файл OUTDIR/down —
503, и запрос пишется в OUTDIR/refused.
"""
import base64, hashlib, hmac, http.server, json, os, ssl, struct, subprocess, sys, tempfile, threading, time, urllib.parse

out = sys.argv[2]
lock = threading.Lock()


def token(body):
    """Код и ответ сервера токенов (RFC 7523)."""
    form = dict(urllib.parse.parse_qsl(body))
    signed, _, signature = form["assertion"].rpartition(".")
    decode = lambda t: base64.urlsafe_b64decode(t + "=" * (-len(t) % 4))
    with tempfile.NamedTemporaryFile() as f:
        f.write(decode(signature))
        f.flush()
        check = ["openssl", "dgst", "-sha256", "-verify", f"{out}/account.pub", "-signature", f.name]
        good = subprocess.run(check, input=signed.encode(), capture_output=True).returncode == 0
    claims = json.loads(decode(signed.split(".")[1]))
    # Часы гостя идут от RTC машины: запас в минуту.
    good = good and abs(time.time() - claims["iat"]) < 60 and claims["aud"].endswith("/token")
    if not good or claims["iss"] != "app@project.test" or claims["scope"] != "files.read":
        return 400, {"error": "invalid_grant"}
    return 200, {"access_token": f"token-{time.time_ns()}", "expires_in": 3600, "token_type": "Bearer"}


stored = {}


def storage(h, body):
    """Код и ответ хранилища: подпись SigV4 для S3 считается заново."""
    quote = lambda t, safe="": urllib.parse.quote(t, safe="-_.~" + safe)
    head = {k.lower(): v.strip() for k, v in h.headers.items()}
    path, _, query = h.path.partition("?")
    path = urllib.parse.unquote(path)
    fields = sorted((quote(n), quote(v)) for n, v in urllib.parse.parse_qsl(query, keep_blank_values=True))
    try:
        kind, _, rest = head["authorization"].partition(" ")
        auth = dict(p.strip().split("=", 1) for p in rest.split(","))
        key_id, *scope = auth["Credential"].split("/")
        names = auth["SignedHeaders"].split(";")
        when = time.mktime(time.strptime(head["x-amz-date"], "%Y%m%dT%H%M%SZ")) - time.timezone
    except (KeyError, ValueError):
        return 403, {"error": "AccessDenied"}
    digest = hashlib.sha256(body).hexdigest()
    text = [h.command, quote(path, "/"), "&".join(f"{n}={v}" for n, v in fields)]
    text += [f"{n}:{' '.join(head[n].split())}" for n in names] + ["", ";".join(names), digest]
    text = hashlib.sha256("\n".join(text).encode()).hexdigest()
    text = "\n".join([kind, head["x-amz-date"], "/".join(scope), text])
    key = b"AWS4" + open(f"{out}/aws_key", "rb").read().strip()
    for part in [*scope, text]:
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    must = {"host", "content-type"} | {n for n in head if n.startswith("x-amz-")}
    good = hmac.compare_digest(key.hex(), auth["Signature"]) and (must & set(head)) <= set(names)
    good = good and abs(time.time() - when) < 60 and scope[1:] == ["eu-central-1", "s3", "aws4_request"]
    if not good or head["x-amz-content-sha256"] != digest or key_id != "AKIATEST":
        return 403, {"error": "SignatureDoesNotMatch"}
    if h.command == "PUT" and path in stored and head.get("if-none-match") == "*":
        return 412, {"error": "PreconditionFailed"}
    if h.command == "PUT":
        stored[path] = digest
        return 200, {}
    if path == "/bucket/":
        return 200, {"keys": sorted(stored)}
    return (200, {"sha256": stored[path]}) if path in stored else (404, {"error": "NoSuchKey"})


def frame(text):
    data = text.encode()
    n = len(data)
    size = bytes([n]) if n < 126 else b"\x7e" + struct.pack(">H", n) if n < 65536 else b"\x7f" + struct.pack(">Q", n)
    return b"\x81" + size + data


slow = peak = 0


class Handler(http.server.BaseHTTPRequestHandler):
    def live(self):
        key = self.headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", base64.b64encode(hashlib.sha1(key.encode()).digest()).decode())
        self.end_headers()
        self.wfile.write(frame("hello"))
        while head := self.rfile.read(2):
            size = head[1] & 0x7F
            if size == 126:
                size = struct.unpack(">H", self.rfile.read(2))[0]
            mask = self.rfile.read(4)
            text = bytes(b ^ mask[i % 4] for i, b in enumerate(self.rfile.read(size)))
            if head[0] == 0x88:
                break
            with lock, open(f"{out}/requests", "a") as f:
                f.write(json.dumps({"method": "SEND", "path": self.path, "headers": {}, "body": text.decode()}) + "\n")
            op = json.loads(text)["op"]
            self.wfile.write(frame({5: "x" * 300000, 9: text.decode()}.get(op, f"op {op}")))
        self.close_connection = True

    def answer(self):
        if self.path.startswith("/live") and self.headers.get("Upgrade") == "websocket":
            return self.live()
        body = raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path.startswith("/bucket/"):
            body = b""
        if len(body) > 1 << 20:
            # Файл — последняя часть формы.
            part = body.partition(b"filename=")[2].partition(b"\r\n\r\n")[2].rpartition(b"\r\n--")[0]
            body = hashlib.sha256(part).hexdigest().encode()
        body = body.decode()
        seen = {"method": self.command, "path": self.path, "headers": dict(self.headers), "body": body}
        names = dict(n for part in (self.connection.getpeercert() or {}).get("subject", ()) for n in part)
        seen["client"] = names.get("commonName")
        down = os.path.exists(f"{out}/down")
        with lock, open(f"{out}/{'refused' if down else 'requests'}", "a") as f:
            f.write(json.dumps(seen) + "\n")
        if self.path == "/v1/stream" and not down:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for part in (b"data: 1\n\n", b"data: 2\n\n", b""):
                self.wfile.write(b"%x\r\n%s\r\n" % (len(part), part))
                self.wfile.flush()
                if part == b"data: 1\n\n":
                    time.sleep(3)
            return
        code, reply = 201 if self.command == "POST" else 200, {"id": "re_1"}
        if self.path == "/slow":
            # Ответ — сколько таких запросов шло сразу, самое большее.
            global slow, peak
            with lock:
                slow += 1
                peak = max(peak, slow)
            time.sleep(40)
            with lock:
                slow -= 1
                reply = {"peak": peak}
        if self.path == "/v1/echo":
            reply = seen["headers"]
        elif self.path.startswith("/go/"):
            code, reply = 302, {}
        elif self.path == "/token":
            code, reply = token(body)
        elif self.path.startswith("/bucket/"):
            code, reply = storage(self, raw)
        reply = json.dumps(reply).encode()
        self.send_response(503 if down else code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(reply)))
        self.send_header("ETag", '"v1"')
        if code == 302:
            self.send_header("Location", "https://" + self.path.removeprefix("/go/"))
        self.end_headers()
        self.wfile.write(reply)

    do_GET = do_POST = do_PUT = do_DELETE = answer

    def log_message(self, *_):
        pass


class Server(http.server.ThreadingHTTPServer):
    # По умолчанию 5: соединения волны запросов терялись бы.
    request_queue_size = 128


tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(f"{out}/server.pem")
if os.path.exists(f"{out}/ca.pem"):
    tls.load_verify_locations(f"{out}/ca.pem")
    tls.verify_mode = ssl.CERT_OPTIONAL
for address in sys.argv[1].split(","):
    host, port = address.rsplit(":", 1)
    server = Server((host, int(port)), Handler)
    server.socket = tls.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=server.serve_forever).start()
print("ready", flush=True)
