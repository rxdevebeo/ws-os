"""Плохие клиенты для проверки освобождения ресурсов (этап 6).

  clients.py stall HOST PORT PATH SECONDS   запрос, прочитать 1 КиБ и перестать читать
  clients.py partial HOST PORT SECONDS      начать заголовки и замолчать
  clients.py idle HOST PORT COUNT SECONDS   открыть COUNT соединений и ничего не слать

Каждая команда держит соединения SECONDS секунд и закрывает их.
"""

import socket
import sys
import time


def connect(host, port, rcvbuf=None):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if rcvbuf:
        # Маленькое окно приёма: сервер быстро упирается в него.
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
    sock.settimeout(10)
    sock.connect((host, port))
    return sock


def main():
    cmd, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
    if cmd == "stall":
        path, seconds = sys.argv[4], float(sys.argv[5])
        sock = connect(host, port, rcvbuf=4096)
        sock.sendall(f"GET {path} HTTP/1.1\r\nHost: wsos\r\n\r\n".encode())
        sock.recv(1024)
        time.sleep(seconds)
        sock.close()
    elif cmd == "partial":
        seconds = float(sys.argv[4])
        sock = connect(host, port)
        sock.sendall(b"GET / HTTP/1.1\r\nHo")
        time.sleep(seconds)
        sock.close()
    elif cmd == "idle":
        count, seconds = int(sys.argv[4]), float(sys.argv[5])
        socks = []
        for _ in range(count):
            try:
                socks.append(connect(host, port))
            except OSError:
                pass
        time.sleep(seconds)
        for sock in socks:
            sock.close()
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
