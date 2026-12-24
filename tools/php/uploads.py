"""PHP из загрузок WordPress не выполняется (tools/test-php.sh,
test-frankenphp.sh). Файлы кладёт tools/php/plant.php из корня сайта.

  uploads.py АДРЕС [--include]
"""

import socket
import sys
import urllib.error
import urllib.request

# Имена *.test — эта машина: сайт выбирается по Host.
lookup = socket.getaddrinfo
socket.getaddrinfo = lambda host, *a, **k: lookup("127.0.0.1" if str(host).endswith(".test") else host, *a, **k)
base = sys.argv[1]
UP = "/wp-content/uploads"
PATHS = ("/x.php", "/X.PHP", "/x.phtml", "/x.php/", "/x.php/y", "/evil/index.php", "/evil/", "/evil", "/evil/?a=1", "/evil%2F",
         "/evil/index.php/y", "/a%0A.php", "/evil/b%0A.PHP", "/evil/../x.php", "/evil//index.php", "//evil/", "/%2E/evil/")


def get(path):
    try:
        with urllib.request.urlopen(base + path, timeout=180) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


status, body = get("/plant.php")
if (status, body) != (200, b"planted"):
    sys.exit(f"FAIL загрузки: не подготовлены: {status} {body[:200]!r}")
for p in PATHS:
    status, body = get(UP + p)
    # Ни выполнить, ни показать исходник; путь с «..» входная точка не берёт вовсе.
    if b"UPLOAD-" in body or status not in ((400, 404) if ".." in p else (404,)):
        sys.exit(f"FAIL загрузки: {UP + p}: {status} {body[:200]!r}")
status, body = get(UP + "/evil/plain.txt")
if (status, body) != (200, b"plain"):
    sys.exit(f"FAIL загрузки: обычный файл не отдаётся: {status} {body[:200]!r}")
# И через include самого приложения: там его останавливает расширение wsos_code.
if "--include" in sys.argv:
    status, body = get("/plant.php?run=1")
    if (status, body) != (200, b"included"):
        sys.exit(f"FAIL загрузки: include выполнил файл из /data: {status} {body[:200]!r}")
    print("ok   WordPress: include файла из загрузок не выполняется")
print(f"ok   WordPress: PHP из загрузок не выполняется, {len(PATHS)} адресов; обычный файл отдаётся")
