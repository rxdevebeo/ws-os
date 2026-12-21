#!/usr/bin/env python3
"""Службы Azure для tools/test-openvmm.sh (AZURE=1): сервер Azure (отчёт о
готовности) и служба метаданных (ключи SSH) на одном порту.

    fake-azure.py ПОРТ КАТАЛОГ

В КАТАЛОГЕ: key.pub — ключ, который служба метаданных отдаёт в publicKeys;
health — тела принятых отчётов о готовности, requests — строки «МЕТОД ПУТЬ».
Слушает все адреса: гость OpenVMM приходит через NAT с адреса хоста.
"""
import http.server
import json
import os
import sys

port, work = int(sys.argv[1]), sys.argv[2]

GOAL = """<?xml version="1.0" encoding="utf-8"?>
<GoalState xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <Version>2012-11-30</Version>
  <Incarnation>7</Incarnation>
  <Machine><ExpectedState>Started</ExpectedState></Machine>
  <Container>
    <ContainerId>11111111-2222-3333-4444-555555555555</ContainerId>
    <RoleInstanceList>
      <RoleInstance>
        <InstanceId>66666666-7777-8888-9999-aaaaaaaaaaaa._wsos-vm</InstanceId>
        <State>Started</State>
      </RoleInstance>
    </RoleInstanceList>
  </Container>
</GoalState>
"""


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def note(self):
        with open(os.path.join(work, "requests"), "a") as f:
            f.write(f"{self.command} {self.path}\n")

    def reply(self, status, body=b"", kind="text/plain"):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.note()
        if self.path == "/machine/?comp=goalstate":
            if self.headers.get("x-ms-version") != "2012-11-30":
                return self.reply(400)
            return self.reply(200, GOAL.encode(), "text/xml")
        if self.path.startswith("/metadata/instance/compute/publicKeys?api-version="):
            if self.headers.get("Metadata") != "true":
                return self.reply(400)
            with open(os.path.join(work, "key.pub")) as f:
                key = f.read().strip()
            keys = [{"keyData": key + "\r\n", "path": "/home/wsos/.ssh/authorized_keys"}]
            return self.reply(200, json.dumps(keys).encode(), "application/json")
        self.reply(404)

    def do_POST(self):
        self.note()
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path != "/machine/?comp=health" or self.headers.get("x-ms-version") != "2012-11-30":
            return self.reply(404)
        with open(os.path.join(work, "health"), "ab") as f:
            f.write(body + b"\n")
        self.reply(200)

    def do_PUT(self):
        self.note()
        self.reply(404)


http.server.ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
