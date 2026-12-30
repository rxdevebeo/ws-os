#!/usr/bin/env python3
"""Диск NBD с энергозависимым кэшем: честный сбой питания (этап 19).

`kill -9` QEMU не теряет ничего: записи гостя уже в кэше хоста. Этот сервер
держит каждую запись в памяти до сброса кэша (FLUSH, FUA) и по команде
«сбой» оставляет на диске случайную часть незафиксированного — по секторам
512 байт и в любом порядке, как это вправе сделать настоящий диск.

    tools/nbd-power.py ФАЙЛ ПОРТ ПОРТ_УПРАВЛЕНИЯ
    tools/nbd-power.py ctl ПОРТ_УПРАВЛЕНИЯ КОМАНДА...

Для QEMU диск — `nbd:127.0.0.1:ПОРТ` (tools/qemu.sh, DATA_DISK). Команды:

    cut [ЗЕРНО]            сбой питания: дальше диск не отвечает, в файле —
                           зафиксированное и случайная часть остального; сервер
                           завершается. Печатает, сколько секторов потеряно
    cut-at N [ЗЕРНО]       то же на N-й записи отсюда: посреди фиксации
    fail ВИД N [ПРОПУСК]   ошибка ввода-вывода на следующих N операциях вида
                           write, read или flush после ПРОПУСК удачных
                           (чтения короче 4 КиБ не в счёт: прошивка и QEMU)
    lose БАЙТ [СЕКТОРОВ]   диск сбрасывается: следующая запись ровно такой длины,
                           когда не сброшено хотя бы столько секторов (1),
                           получает ошибку, а несброшенное забыто
    lose-in-flush БАЙТ     то же посреди следующего сброса кэша: он ждёт записи не
                           короче, теряет всё с ней и отвечает удачей
    stats                  операции, незафиксированные секторы и забытые (lost)
"""
import json
import os
import random
import socket
import struct
import sys
import threading
import time

SECTOR = 512
EIO = 5


class Disk:
    def __init__(self, path):
        self.file = open(path, "r+b", buffering=0)
        self.size = os.fstat(self.file.fileno()).st_size // SECTOR * SECTOR
        # Сектор → версии с последнего сброса, по порядку записи.
        self.cache = {}
        self.lock = threading.Lock()
        self.dead = False
        self.counts = {"read": 0, "write": 0, "flush": 0, "errors": 0, "lost": 0}
        self.faults = {}
        self.cut_at = None
        # Длина записи, с которой теряется кэш; посреди сброса — отдельно.
        self.lose = None
        self.lose_in_flush = None

    def forget(self):
        self.counts["errors"] += 1
        self.counts["lost"] += len(self.cache)
        self.cache.clear()

    def fault(self, kind):
        self.counts[kind] += 1
        skip, left = self.faults.get(kind, (0, 0))
        if skip > 0:
            self.faults[kind] = (skip - 1, left)
        elif left > 0:
            self.faults[kind] = (0, left - 1)
            self.counts["errors"] += 1
            return True
        return False

    def read(self, offset, length):
        self.file.seek(offset)
        data = bytearray(self.file.read(length))
        for i in range(0, length, SECTOR):
            versions = self.cache.get((offset + i) // SECTOR)
            if versions:
                data[i : i + SECTOR] = versions[-1]
        return bytes(data)

    def write(self, offset, data):
        for i in range(0, len(data), SECTOR):
            self.cache.setdefault((offset + i) // SECTOR, []).append(data[i : i + SECTOR])

    def flush(self):
        for sector, versions in self.cache.items():
            self.file.seek(sector * SECTOR)
            self.file.write(versions[-1])
        self.cache.clear()

    def cut(self, seed):
        """Каждый сектор — либо прежний, либо одна из записанных версий."""
        rng = random.Random(seed)
        keep = rng.choice([0.0, 0.1, 0.5, 0.9, 1.0])
        lost = 0
        for sector, versions in self.cache.items():
            if rng.random() < keep:
                version = rng.randrange(len(versions))
                lost += version != len(versions) - 1
                self.file.seek(sector * SECTOR)
                self.file.write(versions[version])
            else:
                lost += 1
        total = len(self.cache)
        self.cache.clear()
        self.dead = True
        return {"unflushed": total, "lost": lost, "keep": keep}


def exactly(sock, n):
    data = bytearray()
    while len(data) < n:
        part = sock.recv(n - len(data))
        if not part:
            raise EOFError
        data += part
    return bytes(data)


FLAGS = 1 | 4 | 8  # HAS_FLAGS, SEND_FLUSH, SEND_FUA


def handshake(sock, disk):
    sock.sendall(b"NBDMAGIC" + b"IHAVEOPT" + struct.pack(">H", 1 | 2))
    client = struct.unpack(">I", exactly(sock, 4))[0]
    while True:
        magic, option, length = struct.unpack(">8sII", exactly(sock, 16))
        if magic != b"IHAVEOPT":
            raise EOFError
        exactly(sock, length)

        def reply(kind, data=b""):
            sock.sendall(struct.pack(">QIII", 0x3E889045565A9, option, kind, len(data)) + data)

        if option == 1:  # EXPORT_NAME
            sock.sendall(struct.pack(">QH", disk.size, FLAGS) + (b"" if client & 2 else bytes(124)))
            return
        if option in (6, 7):  # INFO, GO
            reply(3, struct.pack(">HQH", 0, disk.size, FLAGS))
            reply(3, struct.pack(">HIII", 3, SECTOR, 4096, 32 << 20))
            reply(1)
            if option == 7:
                return
        elif option == 2:  # ABORT
            reply(1)
            raise EOFError
        else:
            reply(0x80000001)  # ERR_UNSUP


def serve(sock, disk):
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    try:
        handshake(sock, disk)
        waiting = None  # сброс, который ждёт записи (lose-in-flush)
        while True:
            magic, flags, kind, cookie, offset, length = struct.unpack(">IHHQQI", exactly(sock, 28))
            if magic != 0x25609513:
                return
            data = exactly(sock, length) if kind == 1 else b""
            if kind == 2:
                return
            with disk.lock:
                if disk.dead:
                    return
                error, out = 0, b""
                name = {0: "read", 1: "write", 3: "flush"}.get(kind)
                if name is None or offset % SECTOR or length % SECTOR or offset + length > disk.size:
                    error = 22
                elif (kind != 0 or length >= 4096) and disk.fault(name):
                    error = EIO
                elif kind == 3 and disk.lose_in_flush and waiting is None:
                    waiting = cookie
                    continue
                elif kind == 1 and waiting is not None and length >= disk.lose_in_flush:
                    disk.forget()
                    disk.lose_in_flush = None
                    sock.sendall(struct.pack(">IIQ", 0x67446698, EIO, cookie))
                    cookie, waiting = waiting, None
                elif kind == 1 and disk.lose and disk.lose[0] == length and len(disk.cache) >= disk.lose[1]:
                    disk.forget()
                    disk.lose = None
                    error = EIO
                elif kind == 0:
                    out = disk.read(offset, length)
                elif kind == 1:
                    disk.write(offset, data)
                    if disk.cut_at:
                        left, seed = disk.cut_at
                        disk.cut_at = (left - 1, seed)
                        if left == 1:
                            print(json.dumps(disk.cut(seed)), flush=True)
                            disk.file.close()
                            os._exit(0)
                    if flags & 1:
                        disk.flush()
                else:
                    disk.flush()
                sock.sendall(struct.pack(">IIQ", 0x67446698, error, cookie) + out)
    except (EOFError, OSError):
        pass
    finally:
        sock.close()


def control(sock, disk):
    with sock:
        words = sock.makefile("r").readline().split()
        with disk.lock:
            if words[:1] == ["cut"]:
                seed = int(words[1]) if len(words) > 1 else time.time_ns()
                reply = disk.cut(seed)
            elif words[:1] == ["cut-at"] and len(words) >= 2:
                disk.cut_at = (int(words[1]), int(words[2]) if len(words) > 2 else time.time_ns())
                reply = {"cut-at": disk.cut_at[0]}
            elif words[:1] == ["fail"] and len(words) >= 3 and words[1] in ("read", "write", "flush"):
                disk.faults[words[1]] = (int(words[3]) if len(words) > 3 else 0, int(words[2]))
                reply = {"fail": disk.faults[words[1]]}
            elif words[:1] == ["lose"] and len(words) >= 2:
                disk.lose = (int(words[1]), int(words[2]) if len(words) > 2 else 1)
                reply = {"lose": disk.lose}
            elif words[:1] == ["lose-in-flush"] and len(words) == 2:
                disk.lose_in_flush = int(words[1])
                reply = {"lose-in-flush": disk.lose_in_flush}
            elif words[:1] == ["stats"]:
                reply = {**disk.counts, "unflushed": len(disk.cache)}
            else:
                reply = {"error": "cut [SEED] | cut-at N [SEED] | fail read|write|flush N [SKIP] | lose BYTES [SECTORS] | lose-in-flush BYTES | stats"}
        sock.sendall((json.dumps(reply) + "\n").encode())
    if disk.dead:
        disk.file.close()
        os._exit(0)


def listen(port, handler, disk):
    server = socket.create_server(("127.0.0.1", port))
    while True:
        sock, _ = server.accept()
        threading.Thread(target=handler, args=(sock, disk), daemon=True).start()


def main():
    if len(sys.argv) >= 4 and sys.argv[1] == "ctl":
        with socket.create_connection(("127.0.0.1", int(sys.argv[2])), timeout=30) as sock:
            sock.sendall((" ".join(sys.argv[3:]) + "\n").encode())
            reply = sock.makefile("r").readline().strip()
        print(reply)
        return int('"error"' in reply)
    if len(sys.argv) != 4:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    disk = Disk(sys.argv[1])
    threading.Thread(target=listen, args=(int(sys.argv[3]), control, disk), daemon=True).start()
    listen(int(sys.argv[2]), serve, disk)


if __name__ == "__main__":
    sys.exit(main())
