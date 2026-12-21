#!/usr/bin/env python3
"""Программный ключ FIDO2 для проверок: агент ssh с одним ключом ed25519-sk.

    tools/fido-agent.py КАТАЛОГ

Слушает КАТАЛОГ/agent.sock (SSH_AUTH_SOCK), открытый ключ пишет в
КАТАЛОГ/key.pub. Настоящее устройство без касания не подпишет, а испортить его
подпись нельзя, поэтому ответ выбирает файл КАТАЛОГ/mode:

    touch          касание (по умолчанию)
    pin            касание и PIN
    untouched      подпись верна, но касания не было
    forged-touch   касания не было, флаг приписан после подписи
    forged-pin     PIN не было, флаг приписан после подписи
    forged-counter другой счётчик, чем под подписью
    application    подпись для чужого приложения
"""
import base64
import hashlib
import os
import pathlib
import socketserver
import struct
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

NAME = b"sk-ssh-ed25519@openssh.com"
# Режим: приложение и флаги под подписью, флаги и сдвиг счётчика в ответе.
MODES = {
    "touch": (b"ssh:", 1, 1, 0),
    "pin": (b"ssh:", 5, 5, 0),
    "untouched": (b"ssh:", 0, 0, 0),
    "forged-touch": (b"ssh:", 0, 1, 0),
    "forged-pin": (b"ssh:", 1, 5, 0),
    "forged-counter": (b"ssh:", 1, 1, 1),
    "application": (b"https://example.com", 1, 1, 0),
}


def string(b):
    return struct.pack(">I", len(b)) + b


def take(b):
    n = struct.unpack(">I", b[:4])[0]
    return b[4 : 4 + n], b[4 + n :]


home = pathlib.Path(sys.argv[1])
key = Ed25519PrivateKey.generate()
raw = key.public_key().public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw
)
blob = string(NAME) + string(raw) + string(b"ssh:")
counter = 0


def sign(data):
    global counter
    counter += 1
    mode = home / "mode"
    name = mode.read_text().strip() if mode.exists() else "touch"
    application, signed, sent, shift = MODES[name]
    message = hashlib.sha256(application).digest() + struct.pack(">BI", signed, counter)
    signature = key.sign(message + hashlib.sha256(data).digest())
    return string(NAME) + string(signature) + struct.pack(">BI", sent, counter + shift)


class Agent(socketserver.StreamRequestHandler):
    def handle(self):
        while head := self.rfile.read(4):
            body = self.rfile.read(struct.unpack(">I", head)[0])
            answer = b"\x05"  # SSH_AGENT_FAILURE
            if body[0] == 11:  # REQUEST_IDENTITIES
                answer = b"\x0c" + struct.pack(">I", 1) + string(blob) + string(b"fido")
            elif body[0] == 13:  # SIGN_REQUEST
                asked, rest = take(body[1:])
                data, _ = take(rest)
                if asked == blob:
                    answer = b"\x0e" + string(sign(data))
            self.wfile.write(string(answer))


path = home / "agent.sock"
path.unlink(missing_ok=True)
os.umask(0o077)
with socketserver.ThreadingUnixStreamServer(str(path), Agent) as server:
    server.daemon_threads = True
    line = f"{NAME.decode()} {base64.b64encode(blob).decode()} fido\n"
    (home / "key.pub").write_text(line)
    server.serve_forever()
