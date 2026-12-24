"""Проход по BookStack (tools/test-cms.sh): вход, книга, страница, картинка,
вложение, поиск, выгрузка в PDF, закрытые пути.

  bookstack.py АДРЕС [again]   again — сайт уже наполнен
"""

import http.cookiejar
import json
import re
import socket
import struct
import sys
import urllib.error
import urllib.parse
import urllib.request
import zlib

# Имена *.test — эта машина: сайт выбирается по Host.
lookup = socket.getaddrinfo
socket.getaddrinfo = lambda host, *a, **k: lookup("127.0.0.1" if str(host).endswith(".test") else host, *a, **k)
base = sys.argv[1]
again = sys.argv[2:] == ["again"]
PASSWORD = "Test-only-password-1"


def browser():
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


web = browser()
token = ""


def get(path, data=None, files=None, code=200, client=None, accept="*/*"):
    headers = {"Accept": accept}
    if data is not None:
        data = {"_token": token, **data}
    if files:
        b = "----wsos"
        parts = [f'--{b}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode() for k, v in data.items()]
        parts += [f'--{b}\r\nContent-Disposition: form-data; name="{k}"; filename="{n}"\r\nContent-Type: {t}\r\n\r\n'.encode()
                  + d + b"\r\n" for k, (n, t, d) in files.items()]
        data = b"".join(parts) + f"--{b}--\r\n".encode()
        headers["Content-Type"] = f"multipart/form-data; boundary={b}"
    elif data is not None:
        data = urllib.parse.urlencode(data).encode()
    try:
        r = (client or web).open(urllib.request.Request(path if path.startswith("http") else base + path, data, headers), timeout=300)
    except urllib.error.HTTPError as e:
        r = e
    body = r.read()
    if r.status != code:
        sys.exit(f"FAIL {path}: {r.status} вместо {code}: {body[:600]!r}")
    return r, body


def has(body, text, what):
    body = body.decode(errors="replace")
    if text not in body:
        seen = re.sub(r"(?:<[^>]+>|\s)+", " ", re.sub(r"(?s)<(script|style|svg).*?</\1>", "", body))
        sys.exit(f"FAIL {what}: нет «{text}»: {seen[:1500]}")


def png(w, h):
    chunk = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
    rows = b"".join(b"\0" + bytes((x * 7 + y * 3) & 255 for x in range(w * 3)) for y in range(h))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) \
        + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b"")


def login(mail, password):
    global token
    _, b = get("/login")
    token = re.search(rb'name="_token" value="([^"]+)"', b)[1].decode()
    r, b = get("/login", {"email": mail, "password": password})
    m = re.search(rb'name="token" content="([^"]+)"', b)
    if m:
        token = m[1].decode()
    return b


for p in ("/.htaccess", "/web.config", "/../.wsos/env.php", "/uploads/x.php", "//web.config"):
    # Путь с «..» входная точка не берёт вовсе.
    get(p, code=400 if ".." in p else 404)
if b"logout" in login("admin@admin.com", "password"):
    sys.exit("FAIL стандартный администратор admin@admin.com действует")
b = login("admin@example.com", PASSWORD)
has(b, "logout", "вход")
print("ok   BookStack: вход, стандартного администратора нет, закрытые пути")
if not again:
    r, b = get("/books", {"name": "Книга о ядре", "description_html": "<p>Описание</p>"},
               {"image": ("cover.png", "image/png", png(600, 400))})
    has(b, "Книга о ядре", "книга")
    book = r.url
    r, b = get(f"{book}/create-page")
    edit = r.url
    page_id = re.search(r"/draft/(\d+)", edit)[1]
    r, b = get("/images/gallery", {"uploaded_to": page_id}, {"file": ("kernel.png", "image/png", png(1200, 800))}, accept="application/json")
    image = json.loads(b)
    get("/attachments/upload", {"uploaded_to": page_id}, {"file": ("notes.txt", "text/plain", "заметка".encode() * 100)}, accept="application/json")
    r, b = get(edit, {"name": "Страница о памяти", "html": f"<p>Виртуальная память</p><p><img src=\"{image['url']}\"></p>", "summary": "", "template": "false"})
    has(b, "Виртуальная память", "страница")
_, b = get("/books")
has(b, "Книга о ядре", "список книг")
r, b = get("/search?term=" + urllib.parse.quote("Виртуальная"))
has(b, "Страница о памяти", "поиск")
page = re.search(rb'href="([^"]+/page/[^"]+)"', b)[1].decode()
r, b = get(page)
images = {u.decode() for u in re.findall(rb'(?:src|href)="([^"]+/uploads/images/[^"]+)"', b)}
attached = re.findall(rb'href="([^"]+/attachments/\d+)"', b)
if not images or not attached:
    sys.exit(f"FAIL на странице картинок {len(images)}, вложений {len(attached)}")
for u in images:
    r, d = get(u)
    if not r.headers["Content-Type"].startswith("image/"):
        sys.exit(f"FAIL {u}: {r.headers['Content-Type']}")
    r, _ = get(u, client=browser(), code=200 if "/login" in browser().open(u).url else 404)
_, d = get(attached[0].decode())
if d != "заметка".encode() * 100:
    sys.exit(f"FAIL вложение: {d[:100]!r}")
r, d = get(page + "/export/pdf")
if not d.startswith(b"%PDF"):
    sys.exit(f"FAIL PDF: {d[:100]!r}")
print(f"ok   BookStack: страница, поиск, картинок {len(images)} (без входа закрыты), вложение, PDF {len(d)} байт")
