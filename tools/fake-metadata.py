#!/usr/bin/env python3
"""Служба метаданных облака для tools/test-ssh-firstboot.sh: одно соединение
на stdin/stdout (guestfwd cmd: QEMU). Каталог теста — аргумент: файл mode
(unavailable, hetzner, ec2), hetzner — тело ответа, ec2.pub — ключ; requests —
журнал запросов."""
import os
import sys

work = sys.argv[1]


def read(name):
    with open(os.path.join(work, name)) as f:
        return f.read()


request = b""
while b"\r\n\r\n" not in request:
    chunk = os.read(0, 4096)
    if not chunk:
        sys.exit()
    request += chunk
line, *headers = request.decode().split("\r\n")
method, path, _ = line.split(" ")
headers = {k.lower(): v.strip() for k, v in (h.split(":", 1) for h in headers if ":" in h)}
with open(os.path.join(work, "requests"), "a") as f:
    f.write(f"{method} {path}\n")

mode = read("mode").strip()
TOKEN = "AQAEtoken=="
keys = "/latest/meta-data/public-keys/"
status, body = 404, "not found"
if mode == "unavailable":
    status, body = 503, "later"
elif mode == "hetzner" and (method, path) == ("GET", "/hetzner/v1/metadata/public-keys"):
    status, body = 200, read("hetzner")
elif mode == "ec2" and path == "/latest/api/token":
    ok = method == "PUT" and "x-aws-ec2-metadata-token-ttl-seconds" in headers
    status, body = (200, TOKEN) if ok else (400, "")
elif mode == "ec2" and headers.get("x-aws-ec2-metadata-token") != TOKEN:
    status, body = 401, ""
elif mode == "ec2" and path == keys:
    status, body = 200, "0=my-key"
elif mode == "ec2" and path == keys + "0/openssh-key":
    status, body = 200, read("ec2.pub")
answer = f"HTTP/1.0 {status} X\r\nContent-Length: {len(body)}\r\n\r\n{body}".encode()
while answer:
    answer = answer[os.write(1, answer):]
