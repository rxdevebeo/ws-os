"""Начальный корпус фаззера SNTP: верный ответ сервера, «Kiss-o'-Death» и ответ
перед добавочной секундой. `python3 seed.py corpus/sntp`."""
import os
import struct
import sys

SINCE_1900 = 2_208_988_800
NOW = 1_800_000_000 + SINCE_1900

for name, leap, stratum in [("reply", 0, 2), ("kiss", 3, 0), ("leap", 1, 1)]:
    # Вход цели: время отправки, задержка и отпечаток запроса, затем пакет.
    head = struct.pack("<3Q", 5_000_000 << 14, 20_000 << 34, 0x1234_5678_9ABC_DEF0)
    stamps = struct.pack(">4Q", *((NOW + s) << 32 for s in (-60, 0, 1, 1)))
    packet = struct.pack(">BBbbII4s", leap << 6 | 4 << 3 | 4, stratum, 6, -20, 0x100, 0x100, b"RATE")
    with open(os.path.join(sys.argv[1], name), "wb") as f:
        f.write(head + packet + stamps)
