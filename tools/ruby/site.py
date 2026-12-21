"""Проход по проверочному приложению Rails (tools/test-ruby.sh).

  site.py АДРЕС new НАЗВАНИЕ   статья с вложением: CSRF, показ, JSON, файл;
                               слова считает очередь, открытой странице
                               статья приходит по WebSocket. Печатает номер
  site.py АДРЕС show НОМЕР НАЗВАНИЕ   статья, счёт слов и вложение на месте
  site.py АДРЕС load ЧИСЛО     столько списков в 8 соединений
"""

import base64
import concurrent.futures
import hashlib
import html
import http.cookiejar
import json
import os
import re
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

base, mode, args = sys.argv[1], sys.argv[2], sys.argv[3:]
WAIT = 180  # без KVM одна страница — секунды
BODY = "раз два три четыре"
jar = http.cookiejar.CookieJar()
web = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def fail(text):
    sys.exit(f"FAIL {text}")


def get(path, data=None, headers={}, code=200):
    url = path if path.startswith("http") else base + path
    try:
        r = web.open(urllib.request.Request(url, data, headers), timeout=WAIT)
    except urllib.error.HTTPError as e:
        r = e
    body = r.read()
    if r.status != code:
        fail(f"{path}: {r.status} вместо {code}: {body[:300]!r}")
    return r, body


def attachment(title):
    """Содержимое вложения: зависит от названия, больше буферов соединения."""
    return hashlib.sha256(title.encode()).digest() * 32768  # 1 МиБ


class Cable:
    """Клиент Action Cable: подписка на поток страницы."""

    def __init__(self, page):
        name = re.search(rb'signed-stream-name="([^"]+)"', page)
        name or fail("на странице нет потока Turbo")
        where = urllib.parse.urlsplit(base)
        self.sock = socket.create_connection((where.hostname, where.port), timeout=WAIT)
        self.sock.sendall(
            f"GET /cable HTTP/1.1\r\nHost: {where.netloc}\r\nOrigin: {base}\r\nUpgrade: websocket\r\n"
            f"Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: actioncable-v1-json\r\n"
            f"Sec-WebSocket-Key: {base64.b64encode(os.urandom(16)).decode()}\r\n\r\n".encode()
        )
        self.file = self.sock.makefile("rb")
        status = self.file.readline()
        if b" 101 " not in status:
            fail(f"WebSocket: {status!r}")
        while self.file.readline().strip():
            pass
        self.want("welcome")
        self.id = json.dumps({"channel": "Turbo::StreamsChannel", "signed_stream_name": html.unescape(name[1].decode())})
        self.send({"command": "subscribe", "identifier": self.id})
        self.want("confirm_subscription")

    def send(self, message):
        data, mask = json.dumps(message).encode(), os.urandom(4)
        size = bytes([0x80 | len(data)]) if len(data) < 126 else bytes([0x80 | 126]) + len(data).to_bytes(2, "big")
        self.sock.sendall(b"\x81" + size + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def receive(self):
        head = self.file.read(2)
        size = head[1] & 127
        if size > 125:
            size = int.from_bytes(self.file.read(2 if size == 126 else 8), "big")
        data = self.file.read(size)
        return json.loads(data) if head[0] & 15 == 1 else {}

    def want(self, kind):
        """Сообщение вида kind или, если kind пуст, данные канала."""
        end = time.time() + WAIT
        while time.time() < end:
            m = self.receive()
            if m.get("type") == kind and (kind or "message" in m):
                return m
        fail(f"WebSocket: нет сообщения {kind or 'канала'} за {WAIT} с")


def show(number, title):
    _, page = get(f"/posts/{number}")
    title.encode() in page or fail(f"статья {number}: нет «{title}»")
    post = json.loads(get(f"/posts/{number}.json")[1])
    if post["words"] != 4:
        fail(f"статья {number}: слов {post['words']}, очередь должна была насчитать 4")
    _, data = get(post["file"])
    data == attachment(title) or fail(f"вложение статьи {number}: {len(data)} байт, не те")


if mode == "new":
    title = args[0]
    r, page = get("/")
    style = re.search(rb'/assets/application-[^"]*css', page) or fail("нет файла стилей")
    get(style[0].decode())
    get("/posts", b"post[title]=x", code=422)  # без токена CSRF
    get("/posts/999999", code=404)
    cable = Cable(page)
    form = get("/posts/new")[1].decode()
    token = html.unescape(re.findall(r'name="authenticity_token" value="([^"]*)"', form)[-1])
    border = "wsos-test-border"
    parts = [("authenticity_token", token), ("post[title]", title), ("post[body]", BODY)]
    data = b"".join(f'--{border}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode() for k, v in parts)
    data += f'--{border}\r\nContent-Disposition: form-data; name="post[file]"; filename="a.bin"\r\n'.encode()
    data += b"Content-Type: application/octet-stream\r\n\r\n" + attachment(title) + f"\r\n--{border}--\r\n".encode()
    r, page = get("/posts", data, {"Content-Type": f"multipart/form-data; boundary={border}"})
    number = r.url.rsplit("/", 1)[1]
    number.isdigit() or fail(f"статья не создана: {r.url}")
    message = cable.want(None)["message"]
    if 'action="prepend"' not in message or title not in message:
        fail(f"WebSocket: {message[:300]}")
    show(number, title)
    print(number)
elif mode == "show":
    show(args[0], args[1])
elif mode == "load":
    count = int(args[0])
    start = time.time()
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        codes = list(pool.map(lambda _: urllib.request.urlopen(base + "/posts", timeout=WAIT).status, range(count)))
    codes == [200] * count or fail(f"страницы: {codes}")
    print(f"{count} страниц в 8 соединений за {time.time() - start:.1f} с")
