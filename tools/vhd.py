#!/usr/bin/env python3
"""Диск VHD фиксированного размера из образа tools/build.sh — для Azure и Hyper-V.

    tools/vhd.py OUT.vhd --image out/wsos-uefi.img [--size-mib N]

Azure принимает только такой VHD, и размер диска в нём — целое число МиБ, не
меньше 20: образ дополняется нулями до границы, до 20 или до N МиБ. Копия GPT и её заголовок
переносятся в новый конец диска; образ для BIOS (MBR) только дополняется.

Azure: загрузка — page blob (`az storage blob upload --type page`), поколение
ВМ — V2 для UEFI и V1 для BIOS. Готовый стенд — tools/azure.sh.

Один и тот же образ даёт один и тот же файл: время в описании нулевое, номер
диска — из суммы содержимого.
"""

import argparse
import hashlib
import os
import struct
import sys
import zlib

SECTOR = 512
MIB = 1 << 20
# Меньший VHD Azure не принимает: «The size of the blob being imported is invalid».
MIN_MIB = 20


def geometry(sectors):
    """Цилиндры, головки, секторы — по алгоритму из описания формата VHD."""
    sectors = min(sectors, 65535 * 16 * 255)
    if sectors >= 65535 * 16 * 63:
        per_track, heads = 255, 16
        tracks = sectors // per_track
    else:
        per_track = 17
        tracks = sectors // per_track
        heads = max((tracks + 1023) // 1024, 4)
        if tracks >= heads * 1024 or heads > 16:
            per_track, heads = 31, 16
            tracks = sectors // per_track
        if tracks >= heads * 1024:
            per_track, heads = 63, 16
            tracks = sectors // per_track
    return tracks // heads, heads, per_track


def footer(size, unique):
    """Описание диска: последний сектор файла."""
    cylinders, heads, per_track = geometry(size // SECTOR)
    f = bytearray(SECTOR)
    struct.pack_into(
        ">8sIIQI4sI4sQQHBBII16s", f, 0,
        b"conectix", 2, 0x10000, 0xFFFFFFFFFFFFFFFF, 0, b"wsos", 0x10000, b"Wi2k",
        size, size, cylinders, heads, per_track, 2, 0, unique)
    struct.pack_into(">I", f, 64, ~sum(f) & 0xFFFFFFFF)
    return bytes(f)


def move_gpt(disk):
    """Ставит копию GPT в конец диска `disk` (bytearray). Без GPT — ничего."""
    if disk[SECTOR:SECTOR + 8] != b"EFI PART":
        return False
    header = bytearray(disk[SECTOR:2 * SECTOR])
    length, crc = struct.unpack_from("<II", header, 12)
    if not 92 <= length <= SECTOR:
        sys.exit("GPT: неверная длина заголовка")
    struct.pack_into("<I", header, 16, 0)
    if zlib.crc32(header[:length]) != crc:
        sys.exit("GPT: неверная сумма заголовка")
    old_backup, = struct.unpack_from("<Q", header, 32)
    first, count, entry, table_crc = struct.unpack_from("<QIII", header, 72)
    entries = bytes(disk[first * SECTOR:first * SECTOR + count * entry])
    if len(entries) != count * entry or zlib.crc32(entries) != table_crc:
        sys.exit("GPT: неверная сумма таблицы разделов")

    last = len(disk) // SECTOR - 1
    blocks = (len(entries) + SECTOR - 1) // SECTOR
    old = old_backup * SECTOR
    if old_backup != last and disk[old:old + 8] == b"EFI PART":
        # Прежняя копия осталась бы посреди диска.
        table, = struct.unpack_from("<Q", disk, old + 72)
        if table + blocks != old_backup:
            sys.exit("GPT: таблица копии не перед её заголовком")
        disk[table * SECTOR:old + SECTOR] = bytes((blocks + 1) * SECTOR)

    def sealed(own, other, table):
        h = bytearray(header)
        struct.pack_into("<QQ", h, 24, own, other)
        struct.pack_into("<Q", h, 48, last - blocks - 1)
        struct.pack_into("<Q", h, 72, table)
        struct.pack_into("<I", h, 16, zlib.crc32(h[:length]))
        return h

    disk[SECTOR:2 * SECTOR] = sealed(1, last, first)
    disk[(last - blocks) * SECTOR:last * SECTOR] = entries.ljust(blocks * SECTOR, b"\0")
    disk[last * SECTOR:] = sealed(last, 1, last - blocks)
    # Защитный MBR: раздел 0xEE на весь диск.
    if disk[450] == 0xEE:
        struct.pack_into("<I", disk, 458, min(last, 0xFFFFFFFF))
    return True


def convert(image, size_mib=None):
    """Содержимое VHD для образа диска `image` (bytes) и есть ли в нём GPT."""
    if not image or len(image) % SECTOR:
        sys.exit("образ пуст или не кратен сектору")
    size = -(-len(image) // MIB) * MIB
    if size_mib is not None:
        if size_mib * MIB < size:
            sys.exit(f"--size-mib {size_mib}: образу нужно не меньше {size // MIB}")
        size = size_mib * MIB
    else:
        size = max(size, MIN_MIB * MIB)
    disk = bytearray(image) + bytes(size - len(image))
    gpt = move_gpt(disk)
    unique = hashlib.sha256(disk).digest()[:16]
    return bytes(disk) + footer(size, unique), gpt


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("out")
    p.add_argument("--image", required=True)
    p.add_argument("--size-mib", type=int)
    a = p.parse_args()
    with open(a.image, "rb") as f:
        data, gpt = convert(f.read(), a.size_mib)
    part = a.out + ".part"
    with open(part, "wb") as f:
        f.write(data)
    os.replace(part, a.out)
    print(f"{a.out}: {(len(data) - SECTOR) // MIB} МиБ, {'GPT' if gpt else 'без GPT'}")


if __name__ == "__main__":
    main()
