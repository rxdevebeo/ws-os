# cryptography (AES-GCM, Ed25519, X.509), bcrypt, argon2-cffi, PyJWT.
import os, datetime, bcrypt, jwt
from argon2 import PasswordHasher
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes
k = AESGCM.generate_key(bit_length=256); n = os.urandom(12)
assert AESGCM(k).decrypt(n, AESGCM(k).encrypt(n, b"data", None), None) == b"data"
sk = ed25519.Ed25519PrivateKey.generate()
name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "wsos")])
now = datetime.datetime.now(datetime.timezone.utc)
cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(sk.public_key())
        .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1)).sign(sk, None))
assert bcrypt.checkpw(b"pw", bcrypt.hashpw(b"pw", bcrypt.gensalt(rounds=10)))
ph = PasswordHasher(); assert ph.verify(ph.hash("pw"), "pw")
print(jwt.decode(jwt.encode({"sub": "1"}, "k" * 32, algorithm="HS256"), "k" * 32, algorithms=["HS256"]))
