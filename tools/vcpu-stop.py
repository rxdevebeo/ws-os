#!/usr/bin/env python3
"""Останавливает отдельные vCPU машины QEMU, как занятый хост.

    tools/vcpu-stop.py run СОКЕТ КОМАНДА...     запустить QEMU и ждать команд
    tools/vcpu-stop.py stop СОКЕТ ПОТОК МС      остановить поток vCPU на МС мс

Гипервизор снимает с процессора один vCPU, а остальные работают. Сигнал
останавливает весь процесс, поэтому поток останавливает ptrace; он разрешён
(Yama) только предку, и QEMU запускает этот же скрипт. Номера потоков — QMP
query-cpus-fast, поле thread-id.
"""
import ctypes
import os
import signal
import socket
import subprocess
import sys
import threading
import time

SEIZE, INTERRUPT, DETACH = 0x4206, 0x4207, 17
WALL = 0x40000000
libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.argtypes = [ctypes.c_long] * 4


def ptrace(request, tid):
    if libc.ptrace(request, tid, 0, 0) < 0:
        raise OSError(ctypes.get_errno(), f"ptrace {request:#x} потока {tid}")


def pause(tid, ms):
    ptrace(SEIZE, tid)
    try:
        ptrace(INTERRUPT, tid)
        os.waitpid(tid, WALL)
        time.sleep(ms / 1000)
    finally:
        ptrace(DETACH, tid)


def run(path, command):
    child = subprocess.Popen(command)
    signal.signal(signal.SIGTERM, lambda *_: child.terminate())
    server = socket.socket(socket.AF_UNIX)
    server.bind(path)
    server.listen()

    def commands():
        while True:
            conn, _ = server.accept()
            with conn:
                try:
                    tid, ms = map(int, conn.recv(64).split())
                    # ptrace — из одного потока: отпускает тот, кто остановил.
                    pause(tid, ms)
                    conn.sendall(b"ok")
                except OSError as err:
                    conn.sendall(str(err).encode())

    threading.Thread(target=commands, daemon=True).start()
    status = child.wait()
    os.unlink(path)
    sys.exit(status if status >= 0 else 128 - status)


def main():
    if len(sys.argv) > 3 and sys.argv[1] == "run":
        run(sys.argv[2], sys.argv[3:])
    if len(sys.argv) == 5 and sys.argv[1] == "stop":
        with socket.socket(socket.AF_UNIX) as s:
            s.connect(sys.argv[2])
            s.sendall(f"{int(sys.argv[3])} {int(sys.argv[4])}".encode())
            answer = s.recv(200).decode()
        sys.exit(0 if answer == "ok" else answer)
    sys.exit(__doc__.strip())


if __name__ == "__main__":
    main()
