"""Начальный корпус фаззера загрузчика ELF: PIE, ET_EXEC, PT_INTERP и
таблица RELA с RELATIVE/IRELATIVE. `python3 seed.py corpus/elf`."""
import os
import struct
import sys

PAGE = 4096
DT_NULL, DT_RELA, DT_RELASZ, DT_RELAENT = 0, 7, 8, 9
RELATIVE, IRELATIVE = 8, 37


def phdr(kind, flags, offset, vaddr, filesz, memsz):
    return struct.pack("<IIQQQQQQ", kind, flags, offset, vaddr, vaddr, filesz, memsz, PAGE)


def elf(kind, segments, phdrs):
    body = bytearray(0x1400)
    body[0:7] = b"\x7fELF\x02\x01"
    struct.pack_into("<HHIQQQIHHHHHH", body, 16, kind, 62, 1, 0x10, 64, 0, 0, 64, 56, len(phdrs), 0, 0, 0)
    for i, entry in enumerate(phdrs):
        body[64 + i * 56 : 64 + (i + 1) * 56] = entry
    for at, data in segments:
        body[at : at + len(data)] = data
    return bytes(body)


def load_file(kind, interp=None):
    segments = []
    phdrs = [
        phdr(1, 5, 0, 0, 0x200, 0x200),
        phdr(1, 6, 0x1000, 0x1000, 0x400, 0x500),
        phdr(2, 6, 0x1000, 0x1000, 0x40, 0x40),
        phdr(1, 4, 0x1200, 0x1200, 72, 72),
    ]
    dynamic = b"".join(
        struct.pack("<QQ", tag, value)
        for tag, value in [
            (DT_RELA, 0x1200),
            (DT_RELASZ, 72),
            (DT_RELAENT, 24),
            (DT_NULL, 0),
        ]
    )
    relocs = b"".join(
        struct.pack("<QQQ", offset, info, addend)
        for offset, info, addend in [
            (0x1100, RELATIVE, 0x1234),
            (0x1110, IRELATIVE, 0),
            (0x1118, (5 << 32) | RELATIVE, 0x2000),
        ]
    )
    segments.append((0x1000, dynamic))
    segments.append((0x1200, relocs))
    if interp is not None:
        path = interp.encode() + b"\0"
        segments.append((0x180, path))
        phdrs.append(phdr(3, 4, 0x180, 0x180, len(path), len(path)))
    return elf(kind, segments, phdrs)


out = sys.argv[1]
os.makedirs(out, exist_ok=True)
seeds = {
    "load-pie": load_file(3),
    "load-exec": load_file(2),
    "load-interp": load_file(3, "/lib/ld-musl-x86_64.so.1"),
}
for name, data in seeds.items():
    with open(os.path.join(out, name), "wb") as file:
        file.write(data)
