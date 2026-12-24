"""Проход по Drupal (tools/test-cms.sh): вход, статья, картинка, закрытые пути.

  drupal.py АДРЕС [again]   again — сайт уже наполнен
"""

import http.cookiejar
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
web = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def get(path, data=None, files=None, code=200):
    headers = {}
    if files:
        b = "----wsos"
        parts = [f'--{b}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode() for k, v in data.items()]
        parts += [f'--{b}\r\nContent-Disposition: form-data; name="{k}"; filename="{n}"\r\nContent-Type: image/png\r\n\r\n'.encode()
                  + d + b"\r\n" for k, (n, d) in files.items()]
        data = b"".join(parts) + f"--{b}--\r\n".encode()
        headers["Content-Type"] = f"multipart/form-data; boundary={b}"
    elif data is not None:
        data = urllib.parse.urlencode(data).encode()
    try:
        r = web.open(urllib.request.Request(base + path, data, headers), timeout=300)
    except urllib.error.HTTPError as e:
        r = e
    body = r.read()
    if r.status != code:
        sys.exit(f"FAIL {path}: {r.status} вместо {code}: {body[:400]!r}")
    return r, body.decode(errors="replace")


def has(body, text, what):
    if text not in body:
        seen = re.sub(r"(?:<[^>]+>|\s)+", " ", re.sub(r"(?s)<(script|style|svg).*?</\1>", "", body))
        sys.exit(f"FAIL {what}: нет «{text}»: {seen[-1500:]}")


def hidden(body, form):
    """Скрытые поля формы."""
    m = re.search(rf'<form[^>]*id="{form}.*?</form>', body, re.S)
    if not m:
        sys.exit(f"FAIL нет формы {form}")
    out = {}
    for tag in re.findall(r"<input[^>]*type=\"hidden\"[^>]*>", m[0]):
        name, value = re.search(r'name="([^"]*)"', tag), re.search(r'value="([^"]*)"', tag)
        if name:
            out[name[1]] = value[1] if value else ""
    return out


def png(w, h):
    chunk = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
    rows = b"".join(b"\0" + bytes((x * 7 + y * 3) & 255 for x in range(w * 3)) for y in range(h))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) \
        + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b"")


_, b = get("/")
has(b, "Сайт на WS-OS", "главная")
for p in ("/sites/default/settings.php", "/sites/default/salt", "/sites/default/site.sqlite", "/composer.lock",
          "/vendor/autoload.php", "/.wsos/setup.php", "/core/lib/Drupal.php", "/core/core.services.yml", "/README.md/../.htaccess",
          "/sites//default/salt", "//sites/default/salt", "/sites/%2Fdefault/salt", "/core//lib/Drupal.php"):
    # Путь с «..» входная точка не берёт вовсе.
    get(p, code=400 if ".." in p else 404)
get("/admin", code=403)
_, b = get("/core/install.php")
has(b, "already installed", "повторная установка")
_, b = get("/user/login")
get("/user/login", {**hidden(b, "user-login-form"), "name": "admin", "pass": PASSWORD, "op": "Log in"})
_, b = get("/admin/reports/status")
has(b, "Drupal Version", "отчёт о состоянии")
errors = re.findall(r'system-status-report__status-title[^>]*status-icon--error.*?</summary>\s*<div[^>]*>(.*?)</div>', b, re.S)
print(f"ok   Drupal: вход, отчёт о состоянии, закрытые пути" + (f"; ошибок {len(errors)}: {errors}" if errors else ""))
if not again:
    _, b = get("/node/add/article")
    name = "files[field_image_0]"
    form = hidden(b, "node-article-form")
    r, b = get("/node/add/article", {**form, "title[0][value]": "Статья о ядре", "body[0][value]": "Текст статьи",
               "field_image_0_upload_button": "Upload"}, {name: ("kernel.png", png(640, 480))})
    has(b, "kernel", "загрузка картинки")
    form = hidden(b, "node-article-form")
    r, b = get("/node/add/article", {**form, "title[0][value]": "Статья о ядре", "body[0][value]": "Текст статьи",
               "field_image[0][alt]": "Ядро", "status[value]": "1", "promote[value]": "1", "op": "Save"})
    has(b, "Текст статьи", "статья")
_, b = get("/node/1")
has(b, "Статья о ядре", "статья")
_, f = get("/")
has(f, "Статья о ядре", "статья на главной")
urls = {u.replace("&amp;", "&") for u in re.findall(r'(?:src|href)="(/sites/default/files/[^"]+)"', b + f)}
images = [u for u in urls if "kernel" in u]
assets = [u for u in urls if "/css/" in u or "/js/" in u]
if not images or not assets:
    sys.exit(f"FAIL картинок {len(images)}, собранных css/js {len(assets)}")
for u in urls:
    get(u)
get("/sites/default/files/x.php", code=404)
print(f"ok   Drupal: статья с картинкой, файлов из /data отдано {len(urls)}: картинок {len(images)}, css и js {len(assets)}")
