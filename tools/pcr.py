#!/usr/bin/env python3
"""Значения PCR измеряемой загрузки, без машины.

    pcr.py ОБРАЗ             PCR 9: ядро, ramdisk и boot.json образа для UEFI
    pcr.py --kernel ФАЙЛ     PCR 11: ядро выпуска (ELF, как у wsos bundle --kernel)
    pcr.py --image-kernel    PCR 11: работает ядро образа

Печатает SHA-256 в том же виде, что `ssh HOST boot`. Файлы из образа достаёт
mcopy (mtools).
"""
import hashlib, struct, subprocess, sys


def sha(data):
    return hashlib.sha256(data).digest()


def pcr(data):
    """Нулевой регистр, дополненный одним событием."""
    return sha(bytes(32) + sha(data)).hex()


def image(path):
    with open(path, "rb") as f:
        f.seek(512)
        header = f.read(512)
        if header[:8] != b"EFI PART":
            sys.exit(f"{path}: не образ для UEFI (нет GPT)")
        f.seek(struct.unpack("<Q", header[72:80])[0] * 512 + 32)
        offset = struct.unpack("<Q", f.read(8))[0] * 512

    def total(name):
        got = subprocess.run(["mcopy", "-i", f"{path}@@{offset}", f"::{name}", "-"], capture_output=True)
        return sha(got.stdout) if got.returncode == 0 else bytes(32)

    sums = [total(n) for n in ("kernel-x86_64", "ramdisk", "boot.json")]
    if sums[0] == bytes(32):
        sys.exit(f"{path}: нет kernel-x86_64")
    return pcr(b"WSOS-BOOT-FILES1" + b"".join(sums))


match sys.argv[1:]:
    case ["--kernel", path]:
        with open(path, "rb") as f:
            print(pcr(b"WSOS-REL-KERNEL1" + sha(f.read())))
    case ["--image-kernel"]:
        print(pcr(b"WSOS-IMG-KERNEL1"))
    case [path] if not path.startswith("-"):
        print(image(path))
    case _:
        sys.exit(__doc__)
