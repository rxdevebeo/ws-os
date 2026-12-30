#!/usr/bin/env python3
"""Диск с ошибками для тестов: сервер NBD поверх файла.

    tools/nbd-faults.py ПОРТ ФАЙЛ УПРАВЛЕНИЕ

QEMU подключает его вместо файла: RELEASE_DISK=nbd://127.0.0.1:ПОРТ. Пока в
файле УПРАВЛЕНИЕ есть слово read, write или flush, такие команды получают EIO.
«read СМЕЩЕНИЕ» — только чтение с этого байта диска и дальше, «write СМЕЩЕНИЕ» —
так же. «first» — не читается первый блок диска. «slow СЕКУНД» —
запись первого блока диска (заголовок выпусков) ждёт столько. «late» — запись
суперблоков тома ложится на диск, но ответ — EIO. «trial» — то же с
заголовком диска выпусков, в котором есть проба. Нет файла или
он пуст — диск исправен. Соединений может быть несколько (миграция).
"""
import os
import socket
import struct
import sys
import threading
import time

IHAVEOPT, OPT_REPLY = 0x49484156454F5054, 0x3E889045565A9
OPT_EXPORT, OPT_ABORT, OPT_INFO, OPT_GO = 1, 2, 6, 7
REP_ACK, REP_INFO, REP_UNSUP = 1, 3, (1 << 31) | 1
FLAGS = 1 | 4 | 8 | 1 << 8  # HAS_FLAGS, SEND_FLUSH, SEND_FUA, CAN_MULTI_CONN
READ, WRITE, DISC, FLUSH = 0, 1, 2, 3
EIO = 5


def broken(control, kind, offset):
    try:
        with open(control, encoding="ascii") as f:
            words = f.read().split()
    except FileNotFoundError:
        return False
    if kind not in words:
        return False
    after = words[words.index(kind) + 1:][:1]
    return not (after and after[0].isdigit() and offset < int(after[0]))


SUPERS = {n * 4096 for n in (0, 1, 16384, 16385)}


def pause(control, kind, offset):
    """Сколько секунд ждёт эта команда."""
    if kind != "write" or offset != 0:
        return 0
    try:
        with open(control, encoding="ascii") as f:
            words = f.read().split()
    except FileNotFoundError:
        return 0
    return int(words[words.index("slow") + 1]) if "slow" in words else 0


def exactly(sock, n):
    data = bytearray()
    while len(data) < n:
        part = sock.recv(n - len(data))
        if not part:
            raise EOFError
        data += part
    return bytes(data)


def negotiate(sock, size):
    sock.sendall(b"NBDMAGIC" + struct.pack(">QH", IHAVEOPT, 1 | 2))
    no_zeroes = struct.unpack(">I", exactly(sock, 4))[0] & 2
    while True:
        _, option, length = struct.unpack(">QII", exactly(sock, 16))
        exactly(sock, length)

        def reply(kind, data=b""):
            sock.sendall(struct.pack(">QIII", OPT_REPLY, option, kind, len(data)) + data)

        if option == OPT_EXPORT:
            sock.sendall(struct.pack(">QH", size, FLAGS) + (b"" if no_zeroes else bytes(124)))
            return True
        if option in (OPT_GO, OPT_INFO):
            reply(REP_INFO, struct.pack(">HQH", 0, size, FLAGS))
            reply(REP_ACK)
            if option == OPT_GO:
                return True
        elif option == OPT_ABORT:
            reply(REP_ACK)
            return False
        else:
            reply(REP_UNSUP)


def serve(sock, fd, control):
    try:
        if not negotiate(sock, os.fstat(fd).st_size):
            return
        while True:
            _, flags, command, cookie, offset, length = struct.unpack(">IHHQQI", exactly(sock, 28))
            data = exactly(sock, length) if command == WRITE else b""
            if command == DISC:
                return
            kind = {READ: "read", WRITE: "write", FLUSH: "flush"}.get(command)
            error, answer = 0, b""
            if wait := pause(control, kind, offset):
                print(f"nbd-faults: write 0 waits {wait} s", flush=True)
                time.sleep(wait)
            if kind is None:
                error = 22
            elif broken(control, kind, offset):
                error = EIO
            elif command == READ and offset < 4096 and broken(control, "first", offset):
                error = EIO
            elif command == READ:
                answer = os.pread(fd, length, offset)
            elif command == WRITE:
                os.pwrite(fd, data, offset)
                if offset in SUPERS and broken(control, "late", offset):
                    error = EIO
                # Байт 17 заголовка — пробный слот, 255 — пробы нет.
                if offset == 0 and data[17] != 255 and broken(control, "trial", offset):
                    error = EIO
            if not error and (command == FLUSH or flags & 1):
                os.fdatasync(fd)
            sock.sendall(struct.pack(">IIQ", 0x67446698, error, cookie) + answer)
    except (EOFError, ConnectionError):
        pass
    finally:
        sock.close()


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__.strip())
    fd = os.open(sys.argv[2], os.O_RDWR)
    listener = socket.create_server(("127.0.0.1", int(sys.argv[1])))
    print("nbd-faults: ready", flush=True)
    while True:
        sock, _ = listener.accept()
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        threading.Thread(target=serve, args=(sock, fd, sys.argv[3]), daemon=True).start()


if __name__ == "__main__":
    main()
