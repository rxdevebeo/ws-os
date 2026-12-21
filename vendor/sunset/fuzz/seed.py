"""Начальный корпус фаззера SSH: клиент до входа (версия, KEXINIT,
ECDH_INIT, NEWKEYS, запрос службы, вход none, вопрос о ключе, вход с
подписью, пароль). Пакеты без шифра (`fuzz-cleartext`).
    python3 seed.py corpus/"""
import os, struct, sys

def s(b):
    if isinstance(b, str): b = b.encode()
    return struct.pack(">I", len(b)) + b

def namelist(*n): return s(",".join(n))

def pkt(payload):
    pad = 8 - (5 + len(payload)) % 8
    if pad < 4: pad += 8
    return struct.pack(">IB", 1 + len(payload) + pad, pad) + payload + b"\0" * pad

kexinit = bytes([20]) + b"\x11" * 16 + namelist("curve25519-sha256", "kex-strict-c-v00@openssh.com", "ext-info-c") \
    + namelist("ssh-ed25519") + namelist("chacha20-poly1305@openssh.com", "aes256-ctr") * 2 \
    + namelist("hmac-sha2-256") * 2 + namelist("none") * 2 + namelist() * 2 + b"\0" + b"\0" * 4
ecdh = bytes([30]) + s(b"\x09" * 32)
newkeys = bytes([21])
service = bytes([5]) + s("ssh-userauth")
none = bytes([50]) + s("root") + s("ssh-connection") + s("none")
key = s("ssh-ed25519") + s(b"\x09" * 32)
query = bytes([50]) + s("root") + s("ssh-connection") + s("publickey") + b"\0" + s("ssh-ed25519") + s(key)
signed = bytes([50]) + s("root") + s("ssh-connection") + s("publickey") + b"\1" + s("ssh-ed25519") + s(key) \
    + s(s("ssh-ed25519") + s(b"\x01" * 64))
password = bytes([50]) + s("root") + s("ssh-connection") + s("password") + b"\0" + s("hunter2")
u32 = lambda n: struct.pack(">I", n)
chan_open = bytes([90]) + s("session") + u32(0) + u32(1 << 20) + u32(32768)
pty = bytes([98]) + u32(0) + s("pty-req") + b"\1" + s("xterm") + u32(80) + u32(24) + u32(0) * 2 + s(b"\x81\0\0\x96\0\0")
shell = bytes([98]) + u32(0) + s("shell") + b"\1"
exec_ = bytes([98]) + u32(0) + s("exec") + b"\1" + s("metrics")
env = bytes([98]) + u32(0) + s("env") + b"\1" + s("LANG") + s("C")
data = bytes([94]) + u32(0) + s("help\r")
window = bytes([93]) + u32(0) + u32(4096)
eof = bytes([96]) + u32(0)
close = bytes([97]) + u32(0)
ident = b"SSH-2.0-OpenSSH_9.9\r\n"
head = ident + pkt(kexinit) + pkt(ecdh) + pkt(newkeys)
seeds = {
    "ident": ident,
    "kexinit": ident + pkt(kexinit),
    "kex": head,
    "auth-none": head + pkt(service) + pkt(none),
    "auth-query": head + pkt(service) + pkt(none) + pkt(query),
    "auth-signed": head + pkt(service) + pkt(query) + pkt(signed),
    "channel-shell": head + pkt(service) + pkt(signed) + pkt(chan_open) + pkt(pty) + pkt(env) + pkt(shell)
        + pkt(data) + pkt(window) + pkt(eof) + pkt(close),
    "channel-exec": head + pkt(service) + pkt(signed) + pkt(chan_open) + pkt(exec_) + pkt(shell) + pkt(close),
    "auth-password": head + pkt(service) + pkt(password) * 3,
}
out = sys.argv[1]
for name, data in seeds.items():
    open(os.path.join(out, "ssh", name), "wb").write(data)
for name, p in [("kexinit", kexinit), ("ecdh", ecdh), ("service", service), ("none", none),
                ("query", query), ("signed", signed), ("password", password), ("chan-open", chan_open), ("pty", pty),
                ("exec", exec_), ("data", data)]:
    open(os.path.join(out, "ssh-packet", name), "wb").write(b"\0" + p)
