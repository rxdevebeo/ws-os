#!/usr/bin/env python3
"""Приёмник оповещений и лога для tools/test-notify.sh.

    notify-mock.py PORT OUTDIR

HTTPS на PORT со своим УЦ (корень — OUTDIR/ca.pem). Тела POST /hook/… — в
OUTDIR/hooks (объект на строку), POST /logs — в OUTDIR/logs, только с
заголовком Authorization из OUTDIR/auth. Пока есть файл OUTDIR/down — 503.
Принятое по TCP на PORT+1 — в OUTDIR/tcp.
"""
import datetime, http.server, ipaddress, json, os, socketserver, ssl, sys, threading
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

port, out = int(sys.argv[1]), sys.argv[2]
now = datetime.datetime.now(datetime.timezone.utc)
lock = threading.Lock()


def pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


def cert(name, key, issuer, issuer_key, extension):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    return (x509.CertificateBuilder().subject_name(name).issuer_name(issuer or name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(extension, critical=isinstance(extension, x509.BasicConstraints))
            .sign(issuer_key, hashes.SHA256()))


ca_key, key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
ca = cert("notify mock CA", ca_key, None, ca_key, x509.BasicConstraints(ca=True, path_length=0))
leaf = cert("notify mock", key, ca.subject, ca_key,
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("10.0.2.2"))]))
with open(f"{out}/server.pem", "wb") as f:
    f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()) + pem(leaf))


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        code = 200
        if os.path.exists(f"{out}/down"):
            code = 503
        elif self.path.startswith("/hook/"):
            with lock, open(f"{out}/hooks", "ab") as f:
                f.write(json.dumps({"path": self.path, "body": json.loads(body)}).encode() + b"\n")
        elif self.path == "/logs":
            if self.headers.get("Authorization") == open(f"{out}/auth").read().strip():
                with lock, open(f"{out}/logs", "ab") as f:
                    f.write(body)
            else:
                code = 401
        else:
            code = 404
        self.send_response(code)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, fmt, *args):
        with lock, open(f"{out}/access", "a") as f:
            f.write(fmt % args + "\n")


class Stream(socketserver.StreamRequestHandler):
    def handle(self):
        for line in self.rfile:
            with lock, open(f"{out}/tcp", "ab") as f:
                f.write(line)


stream = socketserver.ThreadingTCPServer(("127.0.0.1", port + 1), Stream)
stream.daemon_threads = True
threading.Thread(target=stream.serve_forever, daemon=True).start()
server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(f"{out}/server.pem")
server.socket = tls.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
with open(f"{out}/ca.pem", "wb") as f:
    f.write(pem(ca))
server.serve_forever()
