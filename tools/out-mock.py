#!/usr/bin/env python3
"""Получатели для tools/test-out.sh и tools/test-broker.sh.

    out-mock.py АДРЕС:ПОРТ[,АДРЕС:ПОРТ…] OUTDIR

HTTPS с ключом и сертификатом OUTDIR/server.pem. Каждый запрос — строка JSON
в OUTDIR/requests, вместо тела больше 1 МиБ — sha256 файла
из формы. /v1/echo возвращает заголовки запроса, как отладочный адрес.
/v1/stream шлёт событие, через 3 секунды — второе. /token выдаёт токен по
запросу, подписанному ключом OUTDIR/account.pub. Пока есть файл OUTDIR/down —
503, и запрос пишется в OUTDIR/refused.
"""
import base64, hashlib, http.server, json, os, ssl, subprocess, sys, tempfile, threading, time, urllib.parse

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


class Handler(http.server.BaseHTTPRequestHandler):
    def answer(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if len(body) > 1 << 20:
            # Файл — последняя часть формы.
            part = body.partition(b"filename=")[2].partition(b"\r\n\r\n")[2].rpartition(b"\r\n--")[0]
            body = hashlib.sha256(part).hexdigest().encode()
        body = body.decode()
        seen = {"method": self.command, "path": self.path, "headers": dict(self.headers), "body": body}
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
        if self.path == "/v1/echo":
            reply = seen["headers"]
        elif self.path == "/token":
            code, reply = token(body)
        reply = json.dumps(reply).encode()
        self.send_response(503 if down else code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)

    do_GET = do_POST = do_DELETE = answer

    def log_message(self, *_):
        pass


tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(f"{out}/server.pem")
for address in sys.argv[1].split(","):
    host, port = address.rsplit(":", 1)
    server = http.server.ThreadingHTTPServer((host, int(port)), Handler)
    server.socket = tls.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=server.serve_forever).start()
print("ready", flush=True)
