"""WordPress в режиме worker: запросы не видят данных друг друга.

  worker.py АДРЕС   сайт установлен (tools/php/site.py), в нём плагин
                    tools/frankenphp/probe.php
"""

import concurrent.futures
import http.cookiejar
import json
import re
import socket
import sys
import time
import urllib.error
import urllib.request

# Имена *.test — эта машина: сайт выбирается по Host.
lookup = socket.getaddrinfo
socket.getaddrinfo = lambda host, *a, **k: lookup("127.0.0.1" if str(host).endswith(".test") else host, *a, **k)
base = sys.argv[1]
PASSWORD = "Test-only-password-1"


class Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        return None


plain = urllib.request.build_opener(Stay)
jar = http.cookiejar.CookieJar()
admin = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def need(ok, what):
    if not ok:
        sys.exit(f"FAIL {what}")


def get(path, web=plain, data=None, headers={}):
    # 307 на тот же адрес — поток загружается заново после смены настроек.
    for _ in range(10):
        try:
            r = web.open(urllib.request.Request(base + path, data, headers), timeout=180)
        except urllib.error.HTTPError as e:
            r = e
        body = r.read().decode(errors="replace")
        if r.status != 307:
            return r, body
    sys.exit(f"FAIL {path}: 307 десять раз подряд")


def same(body):
    """Страница без порядковых номеров и одноразовых кодов."""
    return re.sub(r"\d+", "N", re.sub(r'"nonce":"\w+"', "", body))


def clean(r, what):
    need(r.headers["X-Probe-Mode"] == "worker", f"{what}: режим {r.headers['X-Probe-Mode']}")
    need(r.headers["X-Probe-Left"] == "clean", f"{what}: осталось от другого запроса: {r.headers['X-Probe-Left']}")


for path in ("/", "/hello-world/", "/?s=alpha", "/no-such-page/", "/feed/") * 3:
    r, body = get(path)
    clean(r, path)
    c, classic = get(path, headers={"Cookie": "wp-classic=1"})
    need(c.headers["X-Probe-Mode"] == "classic", f"{path} с cookie: не обычный режим")
    need(r.status == c.status, f"{path}: код {r.status}, обычным режимом {c.status}")
    need(same(body) == same(classic), f"{path}: страница не та, что обычным режимом")
r, _ = get("/hello-world")
need(r.status == 301 and r.headers["Location"].endswith("/hello-world/"), f"перенаправление: {r.status}")


def search(i):
    mine = f"marker{i:03}x"
    r, body = get(f"/?s={mine}")
    clean(r, mine)
    return mine in body and set(re.findall(r"marker\d{3}x", body)) == {mine}


with concurrent.futures.ThreadPoolExecutor(6) as pool:
    need(all(pool.map(search, range(30))), "страница поиска с чужим запросом")

admin.open(base + "/wp-login.php", timeout=180).read()
login = f"log=admin&pwd={PASSWORD}&wp-submit=Log+In&testcookie=1&redirect_to={base}/".encode()
r, body = get("/wp-login.php", admin, login)
need("wp-admin-bar" in body and r.headers["X-Probe-Mode"] == "classic", "вход: нет панели администратора")
for _ in range(4):
    r, body = get("/")
    clean(r, "после входа")
    need("wp-admin-bar" not in body and "admin@example.com" not in body, "посетитель видит страницу администратора")

_, body = get("/wp-admin/post-new.php", admin)
nonce = re.search(r'createNonceMiddleware\( "(\w+)"', body)
need(nonce, "нет nonce REST")
rest = {"X-WP-Nonce": nonce[1], "Content-Type": "application/json"}


def change(path, value):
    r, body = get(f"/index.php?rest_route=/wp/v2/{path}", admin, json.dumps(value).encode(), rest)
    need(r.status in (200, 201), f"REST {path}: {r.status} {body[:200]}")
    return json.loads(body)


name = f"Имя {int(time.time())}"
was = change("settings", {})["title"]
change("settings", {"title": name})
for _ in range(6):
    r, body = get("/")
    clean(r, "после смены имени")
    need(name in body, "worker показывает старое имя сайта")
change("settings", {"title": was})
post = change("posts", {"title": f"Новая {name}", "content": "текст", "status": "publish"})
for _ in range(4):
    need(f"Новая {name}" in get("/")[1], "worker не видит новую запись")
get(f"/index.php?rest_route=/wp/v2/posts/{post['id']}&force=true&_method=DELETE", admin, b"{}", rest)
print("ok   WordPress worker: страницы, поиск и лента как обычным режимом; "
      "следов чужих запросов, входа и старых настроек нет")
