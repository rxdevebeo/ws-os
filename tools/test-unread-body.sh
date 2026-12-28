#!/usr/bin/env bash
# Программа не читает тел запросов и держит соединение
# (userland/c/unread-body.c), а тело само выглядит запросом. Программу, чей
# сервер ядру не знаком, входная точка просит закрыть соединение после запроса
# с телом, поэтому
#   - подложенный запрос не исполняется;
#   - следующий клиент получает ответ на свой запрос.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/qemu-server.sh
mkdir -p out
work=$(mktemp -d out/test-unread-body.XXXXXX)
root=$work/root
mkdir -p "$root/bin"
gcc -Wall -Wextra -Werror -O2 -static -pthread userland/c/unread-body.c -o "$root/bin/unread-body"
cat >"$work/manifest.toml" <<'TOML'
gateway_rate_per_ip = 10000
gateway_burst_per_ip = 10000

[program.app]
command = ["/bin/unread-body"]
profile = "unrestricted"
port = 3000
TOML
export PROFILE=${PROFILE:-release} ROOTFS=$root MANIFEST=$work/manifest.toml MEMORY=${MEMORY:-1G} APP_PORT=3000
export DISK= RELEASE_DISK= DATA_DISK= FILES_DISK= TIMEOUT=${TIMEOUT:-300}
start_server unread-body
python3 -I - "$((HOST_PORT + 2))" <<'PY' || fail "тело принято за запрос"
import socket, sys, time
port = int(sys.argv[1])

def ask(data):
    """Тело ответа; соединение — новое."""
    with socket.create_connection(("127.0.0.1", port), timeout=20) as s:
        s.sendall(data)
        got = b""
        while b"\r\n\r\n" not in got:
            part = s.recv(65536)
            if not part:
                return b""
            got += part
        head, _, body = got.partition(b"\r\n\r\n")
        size = next((int(l[15:]) for l in head.split(b"\r\n") if l.lower().startswith(b"content-length:")), 0)
        while len(body) < size:
            body += s.recv(65536)
        return body

def get(path):
    return ask(b"GET %s HTTP/1.1\r\nHost: x\r\n\r\n" % path)

for _ in range(100):
    try:
        if get(b"/") == b"path=/":
            break
    except OSError:
        pass
    time.sleep(1)
bad = b"GET /smuggled HTTP/1.1\r\nHost: x\r\n\r\n"
head = b"POST /first HTTP/1.1\r\nHost: x\r\n"
wrong = 0
for i in range(100):
    body = b"Content-Length: %d\r\n\r\n%s" % (len(bad), bad)
    assert ask(head + body) == b"path=/first"
    wrong += get(b"/mine") != b"path=/mine"
count = get(b"/count")
assert (wrong, count) == (0, b"count=0"), f"чужих ответов {wrong} из 100, подложенных запросов {count.decode()}"
PY
echo "ok   unread-body: тело из 100 запросов ни разу не принято за запрос"
rm -rf -- "$work"
