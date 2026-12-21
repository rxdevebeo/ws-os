#!/usr/bin/env python3
"""Помощник QMP: команда монитору QEMU (tools/qemu.sh, QMP_PORT).

Отказы вносятся снаружи, в немодифицированное ядро (этап 19):

    tools/qmp.py АДРЕС КОМАНДА [JSON-аргументы]

    АДРЕС — 127.0.0.1:ПОРТ (TCP) или путь unix-сокета.

    system_reset            аппаратный сброс (с -no-reboot QEMU завершается) —
                            как сброс гипервизором: штатной отметки нет
    quit                    выключение питания
    stop / cont             пауза ВМ и продолжение (часы гостя стоят)
    set_link '{"name": "n0", "up": false}'   сеть выключена
    human-monitor-command '{"command-line": "info status"}'

Печатает поле return ответа (JSON). Код выхода 1 — ошибка QMP или нет сокета.
"""
import json
import socket
import sys
import time


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    addr, command = sys.argv[1], sys.argv[2]
    args = json.loads(sys.argv[3]) if len(sys.argv) > 3 else None
    host, sep, port = addr.rpartition(":")
    for _ in range(50):
        if sep and port.isdigit():
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            target = (host, int(port))
        else:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            target = addr
        try:
            sock.connect(target)
            break
        except OSError:
            sock.close()
            time.sleep(0.1)
    else:
        print(f"qmp: нет монитора на {addr}", file=sys.stderr)
        return 1
    sock.settimeout(10)
    stream = sock.makefile("rwb")

    def reply() -> dict:
        while True:
            line = stream.readline()
            if not line:
                raise EOFError("QEMU закрыл сокет")
            msg = json.loads(line)
            if "event" not in msg:
                return msg

    def send(cmd: str, arguments=None) -> dict:
        msg = {"execute": cmd}
        if arguments is not None:
            msg["arguments"] = arguments
        stream.write(json.dumps(msg).encode() + b"\n")
        stream.flush()
        return reply()

    reply()  # приветствие QMP
    send("qmp_capabilities")
    try:
        r = send(command, args)
    except (EOFError, ConnectionResetError):
        # quit, system_reset с -no-reboot: QEMU может закрыть сокет раньше ответа.
        return 0 if command in ("quit", "system_reset") else 1
    if "error" in r:
        print(f"qmp: {command}: {r['error'].get('desc', r['error'])}", file=sys.stderr)
        return 1
    ret = r.get("return")
    if isinstance(ret, str):
        print(ret, end="" if ret.endswith("\n") else "\n")
    elif ret not in (None, {}):
        print(json.dumps(ret))
    return 0


if __name__ == "__main__":
    sys.exit(main())
