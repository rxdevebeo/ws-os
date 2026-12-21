"""Ключи SSH для сборки ядра (см. docs/technical/CONSOLE.md, «SSH-консоль»).

  ssh-keys.py host-seed FILE        зерно ed25519 (hex, 32 байта) из закрытого ключа
                                    OpenSSH без парольной фразы (ssh-keygen -t ed25519 -N "")
  ssh-keys.py authorized FILE       открытые ключи ssh-ed25519 из authorized_keys,
                                    hex через запятую; об остальных — предупреждение
  ssh-keys.py fingerprint FILE      SHA256-отпечаток открытого ключа хоста, как у ssh-keygen -l

Ключи читаются, но никуда, кроме вывода, не пишутся.
"""

import base64
import hashlib
import struct
import sys


def read_string(data, pos):
    (length,) = struct.unpack(">I", data[pos:pos + 4])
    return data[pos + 4:pos + 4 + length], pos + 4 + length


def private_key(path):
    text = open(path).read()
    body = "".join(l for l in text.splitlines() if l and not l.startswith("-----"))
    data = base64.b64decode(body)
    magic = b"openssh-key-v1\0"
    if not data.startswith(magic):
        sys.exit(f"{path}: не закрытый ключ OpenSSH")
    pos = len(magic)
    cipher, pos = read_string(data, pos)
    _kdf, pos = read_string(data, pos)
    _kdfopts, pos = read_string(data, pos)
    if cipher != b"none":
        sys.exit(f"{path}: ключ защищён парольной фразой, нужен ключ без неё")
    (nkeys,) = struct.unpack(">I", data[pos:pos + 4])
    pos += 4
    public, pos = read_string(data, pos)
    private, pos = read_string(data, pos)
    p = 8  # два checkint
    keytype, p = read_string(private, p)
    if keytype != b"ssh-ed25519" or nkeys != 1:
        sys.exit(f"{path}: нужен один ключ ssh-ed25519")
    pub, p = read_string(private, p)
    secret, p = read_string(private, p)
    return secret[:32], public


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    cmd, path = sys.argv[1], sys.argv[2]
    if cmd == "host-seed":
        seed, _ = private_key(path)
        print(seed.hex())
    elif cmd == "fingerprint":
        _, public = private_key(path)
        digest = base64.b64encode(hashlib.sha256(public).digest()).decode().rstrip("=")
        print(f"SHA256:{digest}")
    elif cmd == "authorized":
        keys = []
        for line in open(path):
            parts = line.split()
            if parts and parts[0] == "sk-ssh-ed25519@openssh.com":
                print(
                    f"{path}: ключ FIDO2 при сборке не встраивается: положите его в секреты образа "
                    "ssh/authorized_keys или добавьте командой key add",
                    file=sys.stderr,
                )
            if len(parts) >= 2 and parts[0] == "ssh-ed25519":
                blob = base64.b64decode(parts[1])
                keytype, p = read_string(blob, 0)
                key, _ = read_string(blob, p)
                if keytype == b"ssh-ed25519" and len(key) == 32:
                    keys.append(key.hex())
        print(",".join(keys))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
