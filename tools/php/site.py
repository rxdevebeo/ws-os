"""Проход по WordPress (tools/php-trace.sh, tools/test-php.sh).

  site.py АДРЕС [again]   установка, страницы, вход, запись через REST,
                          загрузка картинки; again — сайт уже установлен
"""

import http.cookiejar
import json
import re
import socket
import struct
import sys
import time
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
jar = http.cookiejar.CookieJar()
web = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def get(path, data=None, headers={}, code=200):
    if isinstance(data, dict):
        data = urllib.parse.urlencode(data).encode()
    try:
        r = web.open(urllib.request.Request(base + path, data, headers), timeout=180)
    except urllib.error.HTTPError as e:
        r = e
    body = r.read()
    if r.status != code:
        sys.exit(f"FAIL {path}: {r.status} вместо {code}: {body[:300]!r}")
    return r, body


def has(body, text, what):
    if text.encode() not in body:
        sys.exit(f"FAIL {what}: нет «{text}»: {body[:400]!r}")


def png(w, h):
    chunk = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
    rows = b"".join(b"\0" + bytes((x * 7 + y * 3) & 255 for x in range(w * 3)) for y in range(h))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) \
        + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b"")


started = time.monotonic()
if not again:
    _, b = get("/wp-admin/install.php?step=2", {
        "weblog_title": "Сайт на WS-OS", "user_name": "admin", "admin_password": PASSWORD,
        "admin_password2": PASSWORD, "pw_weak": "1", "admin_email": "admin@example.com", "language": ""})
    has(b, "wp-login.php", "установка")
    print(f"ok   WordPress: установка за {time.monotonic() - started:.1f} с")
_, b = get("/")
has(b, "Сайт на WS-OS", "главная")
for p in ("/wp-config.php", "/.htaccess", "/wp-content/uploads/x.php", "//wp-config.php", "/wp-content//uploads/x.php",
          "/wp-content/%2Fuploads/x.php", "/wp-content//plugins/index.php"):
    get(p, code=404)
get("/wp-login.php")
r, b = get("/wp-login.php", {"log": "admin", "pwd": PASSWORD, "wp-submit": "Log In", "testcookie": "1", "redirect_to": base + "/wp-admin/"})
has(b, "wp-admin-bar", "вход")
if not again:
    # Постоянные ссылки: установка сама их не включает — проверяет запросом к
    # себе, а `php -S` в это время занят ею же.
    _, b = get("/wp-admin/options-permalink.php")
    token = re.search(rb'name="_wpnonce" value="(\w+)"', b) or sys.exit("FAIL постоянные ссылки: нет nonce")
    get("/wp-admin/options-permalink.php", {"_wpnonce": token[1].decode(), "_wp_http_referer": "/wp-admin/options-permalink.php",
                                            "selection": "/%postname%/", "permalink_structure": "/%postname%/", "submit": "Save"})
get("/no-such-page/", code=404)
_, b = get("/wp-admin/post-new.php")
nonce = re.search(rb'createNonceMiddleware\( "(\w+)"', b) or sys.exit("FAIL админка: нет nonce REST")
rest = {"X-WP-Nonce": nonce[1].decode()}
title = f"Запись {int(time.time() * 1000)}"
_, b = get("/index.php?rest_route=/wp/v2/posts", json.dumps({"title": title, "content": "Текст из REST", "status": "publish"}).encode(),
           {**rest, "Content-Type": "application/json"}, 201)
link = json.loads(b)["link"]
_, b = get(link.removeprefix(base))
has(b, title, "запись")
_, b = get("/index.php?rest_route=/wp/v2/media", png(1200, 800), {**rest, "Content-Type": "image/png", "Content-Disposition": 'attachment; filename="p.png"'}, 201)
m = json.loads(b)
if len(m["media_details"]["sizes"]) < 3:
    sys.exit(f"FAIL картинка: размеры {list(m['media_details']['sizes'])}")
for url in (m["source_url"], m["media_details"]["sizes"]["medium"]["source_url"]):
    r, b = get(url.removeprefix(base))
    if b[:4] != b"\x89PNG":
        sys.exit("FAIL картинка: не PNG")
get("/wp-cron.php")
if again:
    _, b = get("/index.php?rest_route=/wp/v2/posts&per_page=50")
    print(f"ok   WordPress: записей после перезапуска {len(json.loads(b))}")
print(f"ok   WordPress: главная, 404, вход, запись через REST, картинка и {len(m['media_details']['sizes'])} размеров")
