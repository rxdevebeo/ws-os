#!/usr/bin/env python3
"""Приёмник tools/test-net-budget.sh: TCP и UDP на 127.0.0.1.

net-sink.py ФАЙЛ — в ФАЙЛ раз в 100 мс пишется строка
«порт_TCP порт_UDP байт_TCP байт_UDP секунды».
"""

import os
import selectors
import socket
import sys
import time


def main() -> None:
    out = sys.argv[1]
    tcp = socket.create_server(("127.0.0.1", 0))
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))
    sel = selectors.DefaultSelector()
    for s in (tcp, udp):
        s.setblocking(False)
        sel.register(s, selectors.EVENT_READ)
    got = [0, 0]
    written = 0.0
    while True:
        for key, _ in sel.select(0.1):
            s = key.fileobj
            if s is tcp:
                conn, _ = tcp.accept()
                conn.setblocking(False)
                sel.register(conn, selectors.EVENT_READ)
                continue
            try:
                data = s.recv(1 << 18)
            except BlockingIOError:
                continue
            except OSError:
                data = b""
            if s is udp:
                got[1] += len(data)
            elif data:
                got[0] += len(data)
            else:
                sel.unregister(s)
                s.close()
        now = time.monotonic()
        if now - written >= 0.1:
            written = now
            with open(out + ".new", "w", encoding="ascii") as f:
                f.write(f"{tcp.getsockname()[1]} {udp.getsockname()[1]} {got[0]} {got[1]} {now:.3f}\n")
            os.replace(out + ".new", out)


main()
