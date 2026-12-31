#!/usr/bin/env python3
"""Тестовый сервер ACME (RFC 8555) для tools/test-acme.sh: каталог, nonce,
учётные записи, заказы, проверка HTTP-01 и выпуск — строго, как настоящий УЦ
(подпись JWS ES256 по jwk/kid, одноразовые nonce, url в заголовке JWS,
key authorization с отпечатком ключа RFC 7638, имена CSR = имена заказа).
Для WS-OS дополнительно требуются ключ P-384 и подпись CSR ECDSA/SHA-384.

    acme-mock.py PORT OUTDIR HTTP_PORT

PORT — HTTPS (сертификат на 10.0.2.2 и 127.0.0.1 от своего УЦ, корень —
OUTDIR/ca.pem); проверка HTTP-01 — GET http://127.0.0.1:HTTP_PORT/... с
Host: имя. Журнал событий — OUTDIR/events (строки «validated NAME»,
«issued NAMES», «badnonce», «invalid NAME»). Первый nonce отвергается
(badNonce), чтобы клиент проверил повтор. Пока есть файл OUTDIR/expired,
сертификаты выпускаются уже истёкшими: такой ядро не поставит.
"""
import base64, datetime, hashlib, http.client, http.server, json, os, ssl, sys, threading, ipaddress
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID, SignatureAlgorithmOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

port, outdir, http_port = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])
os.makedirs(outdir, exist_ok=True)
lock = threading.Lock()
now = datetime.datetime.now(datetime.timezone.utc)


def event(line):
    with lock, open(os.path.join(outdir, "events"), "a") as f:
        f.write(line + "\n")


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64u(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def make_cert(subject, issuer, key, issuer_key, sans, ca=False, days=90):
    b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(hours=1))
         .not_valid_after(now + datetime.timedelta(days=days)))
    if ca:
        b = b.add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        b = b.add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False,
                                          key_encipherment=False, data_encipherment=False, key_agreement=False,
                                          encipher_only=False, decipher_only=False), critical=True)
    else:
        b = b.add_extension(x509.SubjectAlternativeName(sans), critical=False)
        b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        b = b.add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    return b.sign(issuer_key, hashes.SHA256())


ca_key = ec.generate_private_key(ec.SECP256R1())
ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "WS-OS ACME test CA")])
ca_cert = make_cert(ca_name, ca_name, ca_key, ca_key, None, ca=True, days=30)
srv_key = ec.generate_private_key(ec.SECP256R1())
srv_cert = make_cert(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "acme-mock")]), ca_name, srv_key, ca_key,
                     [x509.IPAddress(ipaddress.ip_address("10.0.2.2")), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))])
ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
with open(os.path.join(outdir, "ca.pem"), "wb") as f:
    f.write(ca_pem)
with open(os.path.join(outdir, "server.pem"), "wb") as f:
    f.write(srv_cert.public_bytes(serialization.Encoding.PEM))
    f.write(srv_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

nonces, accounts, orders, authzs, certs = set(), {}, {}, {}, {}
first_nonce = [True]
counter = [0]


def new_id():
    with lock:
        counter[0] += 1
        return str(counter[0])


def new_nonce():
    n = b64u(os.urandom(16))
    with lock:
        nonces.add(n)
    return n


def thumbprint(jwk):
    canon = json.dumps({k: jwk[k] for k in ("crv", "kty", "x", "y")}, separators=(",", ":"), sort_keys=True)
    return b64u(hashlib.sha256(canon.encode()).digest())


def public_key(jwk):
    if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        raise ValueError("only P-256 keys")
    x, y = int.from_bytes(unb64u(jwk["x"]), "big"), int.from_bytes(unb64u(jwk["y"]), "big")
    return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()


class Problem(Exception):
    def __init__(self, status, kind, detail):
        self.status, self.kind, self.detail = status, kind, detail


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def base(self):
        return f"https://{self.headers.get('Host')}"

    def send(self, status, body=b"", ctype="application/json", headers=()):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Replay-Nonce", new_nonce())
        self.send_header("Connection", "close")
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self.close_connection = True

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        b = self.base()
        if self.path == "/directory":
            self.send(200, {"newNonce": b + "/nonce", "newAccount": b + "/account", "newOrder": b + "/order",
                            "meta": {"termsOfService": b + "/tos"}})
        elif self.path == "/nonce":
            self.send(200 if self.command == "HEAD" else 204)
        else:
            self.send(404, {"type": "urn:ietf:params:acme:error:malformed", "detail": "no such resource"})

    def verify(self):
        """Тело JWS → (payload | None для POST-as-GET, учётная запись или jwk)."""
        n = int(self.headers.get("Content-Length", "0"))
        if self.headers.get("Content-Type") != "application/jose+json":
            raise Problem(415, "malformed", "Content-Type must be application/jose+json")
        jws = json.loads(self.rfile.read(n))
        prot = json.loads(unb64u(jws["protected"]))
        if prot.get("alg") != "ES256":
            raise Problem(400, "badSignatureAlgorithm", "ES256 only")
        with lock:
            fresh = prot.get("nonce") in nonces
            nonces.discard(prot.get("nonce"))
        if not fresh or first_nonce[0]:
            first_nonce[0] = False
            event("badnonce")
            raise Problem(400, "badNonce", "nonce unknown or used")
        if prot.get("url") != self.base() + self.path:
            raise Problem(401, "unauthorized", f"url {prot.get('url')} is not {self.base() + self.path}")
        if ("jwk" in prot) == ("kid" in prot):
            raise Problem(400, "malformed", "exactly one of jwk and kid")
        if "jwk" in prot:
            if self.path != "/account":
                raise Problem(400, "malformed", "jwk only for newAccount")
            jwk, acct = prot["jwk"], None
        else:
            acct = accounts.get(prot["kid"].rsplit("/", 1)[-1])
            if acct is None or prot["kid"] != self.base() + "/acct/" + acct["id"]:
                raise Problem(400, "accountDoesNotExist", "no such account")
            jwk = acct["jwk"]
        sig = unb64u(jws["signature"])
        if len(sig) != 64:
            raise Problem(400, "malformed", "ES256 signature is 64 bytes r||s")
        der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
        try:
            public_key(jwk).verify(der, (jws["protected"] + "." + jws["payload"]).encode(), ec.ECDSA(hashes.SHA256()))
        except Exception:
            raise Problem(400, "malformed", "bad JWS signature")
        payload = json.loads(unb64u(jws["payload"])) if jws["payload"] else None
        return payload, jwk, acct

    def do_POST(self):
        try:
            payload, jwk, acct = self.verify()
            self.route(payload, jwk, acct)
        except Problem as p:
            self.send(p.status, {"type": "urn:ietf:params:acme:error:" + p.kind, "detail": p.detail}, "application/problem+json")

    def route(self, payload, jwk, acct):
        b, path = self.base(), self.path
        if path == "/account":
            if not payload or payload.get("termsOfServiceAgreed") is not True:
                raise Problem(400, "malformed", "termsOfServiceAgreed must be true")
            tp = thumbprint(jwk)
            found = next((a for a in accounts.values() if a["thumb"] == tp), None)
            if found is None:
                found = {"id": new_id(), "jwk": jwk, "thumb": tp}
                accounts[found["id"]] = found
                event("account " + found["id"])
            self.send(201, {"status": "valid", "contact": payload.get("contact", [])}, headers=[("Location", b + "/acct/" + found["id"])])
        elif path == "/order":
            names = [i["value"] for i in payload["identifiers"] if i.get("type") == "dns"]
            if not names:
                raise Problem(400, "malformed", "no dns identifiers")
            oid = new_id()
            ids = []
            for name in names:
                aid = new_id()
                authzs[aid] = {"name": name, "status": "pending", "token": b64u(os.urandom(24)), "acct": acct["id"], "error": None}
                ids.append(aid)
            orders[oid] = {"names": names, "authz": ids, "status": "pending", "acct": acct["id"], "cert": None}
            self.send(201, self.order_json(oid), headers=[("Location", b + "/order/" + oid)])
        elif path.startswith("/order/"):
            self.send(200, self.order_json(path.split("/")[-1]))
        elif path.startswith("/authz/"):
            self.send(200, self.authz_json(path.split("/")[-1]))
        elif path.startswith("/chall/"):
            aid = path.split("/")[-1]
            a = authzs[aid]
            if a["status"] == "pending":
                self.validate(a, accounts[a["acct"]]["thumb"])
            self.send(200, self.authz_json(aid)["challenges"][0])
        elif path.startswith("/finalize/"):
            oid = path.split("/")[-1]
            o = orders[oid]
            if any(authzs[i]["status"] != "valid" for i in o["authz"]):
                raise Problem(403, "orderNotReady", "authorizations are not valid")
            csr = x509.load_der_x509_csr(unb64u(payload["csr"]))
            key = csr.public_key()
            if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP384R1):
                raise Problem(400, "badCSR", "CSR public key must use secp384r1")
            if csr.signature_algorithm_oid != SignatureAlgorithmOID.ECDSA_WITH_SHA384:
                raise Problem(400, "badCSR", "CSR signature algorithm must be ecdsa-with-SHA384")
            if not csr.is_signature_valid:
                raise Problem(400, "badCSR", "CSR signature")
            sans = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
            if sorted(sans) != sorted(o["names"]):
                raise Problem(400, "badCSR", f"CSR names {sans} are not {o['names']}")
            days = -1 if os.path.exists(os.path.join(outdir, "expired")) else 90
            builder = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, o["names"][0])]))
                       .issuer_name(ca_name).public_key(key).serial_number(x509.random_serial_number())
                       .not_valid_before(now - datetime.timedelta(days=2) if days < 0 else now - datetime.timedelta(hours=1))
                       .not_valid_after(now + datetime.timedelta(days=days))
                       .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in o["names"]]), critical=False)
                       .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False))
            leaf = builder.sign(ca_key, hashes.SHA256())
            cid = new_id()
            certs[cid] = leaf.public_bytes(serialization.Encoding.PEM) + ca_pem
            o["cert"], o["status"] = cid, "valid"
            event("issued " + " ".join(o["names"]))
            self.send(200, self.order_json(oid), headers=[("Location", b + "/order/" + oid)])
        elif path.startswith("/cert/"):
            self.send(200, certs[path.split("/")[-1]], "application/pem-certificate-chain")
        else:
            raise Problem(404, "malformed", "no such resource")

    def validate(self, a, thumb):
        expected = a["token"] + "." + thumb
        try:
            c = http.client.HTTPConnection("127.0.0.1", http_port, timeout=10)
            c.request("GET", "/.well-known/acme-challenge/" + a["token"], headers={"Host": a["name"]})
            r = c.getresponse()
            body = r.read().decode(errors="replace").strip()
            ok, why = r.status == 200 and body == expected, f"HTTP {r.status}: {body[:80]!r}"
        except Exception as e:
            ok, why = False, str(e)
        a["status"] = "valid" if ok else "invalid"
        a["error"] = None if ok else {"type": "urn:ietf:params:acme:error:unauthorized", "detail": why}
        event(("validated " if ok else "invalid ") + a["name"])

    def order_json(self, oid):
        o, b = orders[oid], self.base()
        if o["status"] == "pending" and all(authzs[i]["status"] == "valid" for i in o["authz"]):
            o["status"] = "ready"
        if any(authzs[i]["status"] == "invalid" for i in o["authz"]):
            o["status"] = "invalid"
        j = {"status": o["status"], "identifiers": [{"type": "dns", "value": n} for n in o["names"]],
             "authorizations": [b + "/authz/" + i for i in o["authz"]], "finalize": b + "/finalize/" + oid}
        if o["cert"]:
            j["certificate"] = b + "/cert/" + o["cert"]
        return j

    def authz_json(self, aid):
        a, b = authzs[aid], self.base()
        ch = {"type": "http-01", "url": b + "/chall/" + aid, "token": a["token"],
              "status": a["status"] if a["status"] != "pending" else "pending"}
        if a["error"]:
            ch["error"] = a["error"]
        return {"status": a["status"], "identifier": {"type": "dns", "value": a["name"]},
                "challenges": [ch, {"type": "dns-01", "url": b + "/chall-dns/" + aid, "token": a["token"], "status": "pending"}]}


ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(os.path.join(outdir, "server.pem"))
srv = http.server.ThreadingHTTPServer(("0.0.0.0", port), Handler)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
event("ready")
srv.serve_forever()
