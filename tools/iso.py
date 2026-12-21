#!/usr/bin/env python3
"""Загрузочный ISO WS-OS (El Torito) из готовых образов tools/build.sh.

    tools/iso.py OUT.iso --uefi out/wsos-uefi.img

Раздел ESP образа (GPT) — образ El Torito без эмуляции, платформа 0xEF;
прошивка UEFI видит в нём FAT с загрузчиком, ядром и ramdisk.

Только UEFI. Для BIOS образ с эмуляцией жёсткого диска не годится: первая
стадия загрузчика (`bootloader` 0.11) требует расширений INT13 (AH=41h), а
эмуляция El Torito в SeaBIOS их не даёт (ошибка «!y» на экране).

Файловая система ISO9660 пуста: всё нужное — в образах загрузки. Без
внешних программ (xorriso, genisoimage).
"""

import argparse
import struct
import sys

SECTOR = 2048
ESP_GUID = bytes.fromhex("28732ac11ff8d211ba4b00a0c93ec93b")  # C12A7328-F81F-11D2-BA4B-00A0C93EC93B


def both16(v):
    return struct.pack("<H", v) + struct.pack(">H", v)


def both32(v):
    return struct.pack("<I", v) + struct.pack(">I", v)


def text(s, n):
    return s.encode("ascii").ljust(n, b" ")[:n]


def sectors(n):
    return (n + SECTOR - 1) // SECTOR


def esp_of(image):
    """Байты раздела ESP образа GPT (сектор 512)."""
    with open(image, "rb") as f:
        disk = f.read()
    header = disk[512:1024]
    if header[:8] != b"EFI PART":
        sys.exit(f"{image}: нет заголовка GPT")
    entries_lba, count, size = struct.unpack_from("<QII", header, 72)
    for i in range(count):
        e = disk[entries_lba * 512 + i * size:][:size]
        if e[:16] == ESP_GUID:
            first, last = struct.unpack_from("<QQ", e, 32)
            return disk[first * 512:(last + 1) * 512]
    sys.exit(f"{image}: нет раздела ESP")


def dir_record(lba, size, ident):
    rec = bytes([34, 0]) + both32(lba) + both32(size) + bytes(7) + bytes([2, 0, 0]) + both16(1) + bytes([1]) + ident
    return rec


def validation(platform):
    e = bytearray(32)
    e[0] = 1
    e[1] = platform
    e[4:28] = text("WS-OS", 24)
    e[30], e[31] = 0x55, 0xAA
    total = sum(struct.unpack("<16H", bytes(e))) & 0xFFFF
    struct.pack_into("<H", e, 28, (-total) & 0xFFFF)
    return bytes(e)


def boot_entry(media, system_type, count, lba):
    e = bytearray(32)
    e[0] = 0x88
    e[1] = media
    e[4] = system_type
    struct.pack_into("<HI", e, 6, count, lba)
    return bytes(e)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--uefi", required=True, help="образ FIRMWARE=uefi (GPT с ESP)")
    a = ap.parse_args()

    esp = esp_of(a.uefi)

    # Раскладка: 16 системная область, 16 PVD, 17 загрузочная запись,
    # 18 конец дескрипторов, 19 каталог загрузки, 20 корень, 21–22 таблицы
    # путей, дальше ESP.
    catalog, root, l_path, m_path = 19, 20, 21, 22
    esp_lba = 23
    total = esp_lba + sectors(len(esp))

    path_entry = lambda lba, pack: bytes([1, 0]) + struct.pack(pack, lba) + struct.pack(pack[0] + "H", 1) + b"\x00\x00"
    pvd = bytearray(SECTOR)
    pvd[0:7] = b"\x01CD001\x01"
    pvd[8:40] = text("", 32)
    pvd[40:72] = text("WSOS", 32)  # d-символы ISO 9660: без дефиса
    pvd[80:88] = both32(total)
    pvd[120:124] = both16(1)
    pvd[124:128] = both16(1)
    pvd[128:132] = both16(SECTOR)
    pvd[132:140] = both32(10)
    struct.pack_into("<I", pvd, 140, l_path)
    struct.pack_into(">I", pvd, 148, m_path)
    pvd[156:190] = dir_record(root, SECTOR, b"\x00")
    pvd[190:813] = b" " * (813 - 190)
    for off in (813, 830, 847, 864):
        pvd[off:off + 17] = b"0" * 16 + b"\x00"
    pvd[881] = 1

    brvd = bytearray(SECTOR)
    brvd[0:7] = b"\x00CD001\x01"
    brvd[7:39] = b"EL TORITO SPECIFICATION".ljust(32, b"\x00")
    struct.pack_into("<I", brvd, 0x47, catalog)

    term = bytearray(SECTOR)
    term[0:7] = b"\xffCD001\x01"

    # Число секторов по 512 в записи — 16 бит; больше — 0: прошивка UEFI
    # (EDK2) тогда берёт размер до конца носителя, а FAT знает свой размер.
    esp_count = len(esp) // 512 if len(esp) // 512 <= 0xFFFF else 0
    cat = (validation(0xEF) + boot_entry(0, 0, esp_count, esp_lba)).ljust(SECTOR, b"\x00")

    rootdir = (dir_record(root, SECTOR, b"\x00") + b"\x00" + dir_record(root, SECTOR, b"\x01") + b"\x00").ljust(SECTOR, b"\x00")

    with open(a.out, "wb") as f:
        f.write(bytes(16 * SECTOR))
        for s in (pvd, brvd, term, cat, rootdir):
            f.write(s)
        f.write(path_entry(root, "<I").ljust(SECTOR, b"\x00"))
        f.write(path_entry(root, ">I").ljust(SECTOR, b"\x00"))
        f.write(esp.ljust(sectors(len(esp)) * SECTOR, b"\x00"))
    print(f"{a.out}: {total * SECTOR // 1024} KiB, UEFI (ESP {len(esp) // 1024} KiB)")


if __name__ == "__main__":
    main()
