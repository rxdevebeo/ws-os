"""Проход по проверочному Laravel (tools/frankenphp-trace.sh, test-frankenphp.sh).

  site.py АДРЕС [ЗАПИСЕЙ]   ЗАПИСЕЙ — сколько их уже должно быть
"""

import http.cookiejar
import json
import socket
import sys
import urllib.request

# Имена *.test — эта машина: сайт выбирается по Host.
lookup = socket.getaddrinfo
socket.getaddrinfo = lambda host, *a, **k: lookup("127.0.0.1" if str(host).endswith(".test") else host, *a, **k)
base = sys.argv[1]
before = int(sys.argv[2]) if sys.argv[2:] else 0
web = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def get(path, data=None):
    headers = {"Content-Type": "text/plain"} if data else {}
    with web.open(urllib.request.Request(base + path, data, headers), timeout=180) as r:
        return r.read().decode()


def need(ok, what):
    if not ok:
        sys.exit(f"FAIL {what}")


need("Laravel" in get("/"), "главная")
notes = json.loads(get("/notes"))
need(len(notes) == before, f"записей {len(notes)}, ждали {before}")
for i in range(10):
    get("/notes", f"заметка {i}".encode())
notes = json.loads(get("/notes"))
need(len(notes) == before + 10 and notes[0]["text"] == "заметка 9", f"запись: {notes[:1]}")
need([get("/visits") for _ in range(3)] == ["1", "2", "3"], "сессия")
counts = [int(get("/count")) for _ in range(20)]
need(max(counts) > 1, f"приложение не остаётся в памяти: {counts}")
print(f"ok   Laravel: главная, 10 записей, сессия в базе; приложение в памяти (счётчик до {max(counts)})")
