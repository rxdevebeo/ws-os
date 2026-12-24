#!/usr/bin/env python3
"""Сервер времени для стендов (tools/test-clock.sh).

    ntp-mock.py ПОРТ ФАЙЛ ЭТАЛОН    отвечать по SNTP эталонным временем
    ntp-mock.py look URL ЭТАЛОН     «часы минус эталон, мс» и остальные поля
                                    ответа userland/js/clock.js

Эталон — время хоста на старте стенда (файл, создаётся первым вызовом) плюс
CLOCK_MONOTONIC_RAW: обычные часы WSL подводит своя подстройка — до 2% хода и
скачки на полсекунды. Сдвиг ответа (секунды, дробные) — в ФАЙЛЕ, читается на
каждый запрос: `off` — не отвечать, `deny` — kiss-o'-death.
"""
import os
import socket
import struct
import sys
import time
import urllib.request

NTP_UNIX = 2_208_988_800


def reference(path):
    # Готовым файлом: соседний сервер, запущенный в тот же миг, прочёл бы пустой.
    draft = f"{path}.{os.getpid()}"
    with open(draft, "w", encoding="ascii") as f:
        f.write(repr(time.time() - time.clock_gettime(time.CLOCK_MONOTONIC_RAW)))
    try:
        os.link(draft, path)
    except FileExistsError:
        pass
    finally:
        os.unlink(draft)
    with open(path, encoding="ascii") as f:
        base = float(f.read())
    return lambda: base + time.clock_gettime(time.CLOCK_MONOTONIC_RAW)


now = reference(sys.argv[3])
if sys.argv[1] == "look":
    before = now()
    with urllib.request.urlopen(sys.argv[2], timeout=10) as r:
        clock, *rest = r.read().decode().split()
    print(round(int(clock) - (before + now()) * 500), *rest)
    sys.exit()

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", int(sys.argv[1])))
while True:
    data, peer = sock.recvfrom(1500)
    got = now()
    with open(sys.argv[2], encoding="ascii") as f:
        mode = f.read().strip()
    if mode == "off" or len(data) < 48:
        continue
    shift = 0.0 if mode == "deny" else float(mode)

    def stamp(t):
        t += shift + NTP_UNIX
        return struct.pack(">II", int(t) & 0xFFFFFFFF, int(t % 1 * 2**32))

    head = struct.pack(">BBbb", 4 << 3 | 4, 0 if mode == "deny" else 2, 6, -20)
    reply = head + bytes(8) + b"TEST" + stamp(got) + data[40:48] + stamp(got)
    sock.sendto(reply + stamp(now()), peer)
    print(f"{got:.3f} {mode}", flush=True)
