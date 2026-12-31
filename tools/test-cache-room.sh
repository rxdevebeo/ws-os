#!/usr/bin/env bash
# Счёт страниц кэша ответов (httpd/src/cache.rs, бюджет 1 МиБ) в QEMU, программа —
# userland/c/cache-room.c:
#   - тело неизвестной длины занимает столько же, сколько такое же с
#     Content-Length, на любой границе размера заголовка;
#   - ответ, который не поместился, отдаёт место сразу, а не в конце передачи:
#     другой ответ за это время сохраняется;
#   - запись удалена, пока её отдают медленному клиенту: занятое видно до конца
#     отдачи и становится нулём после неё без новых ответов.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/qemu-server.sh
mkdir -p out
work=$(mktemp -d out/test-cache-room.XXXXXX)
qemu=
cleanup() {
    [[ -z $qemu ]] || { kill "$qemu" 2>/dev/null || true; wait "$qemu" 2>/dev/null || true; }
    rm -rf -- "$work"
}
trap cleanup EXIT
mkdir -p "$work/root/bin"
gcc -Wall -Wextra -Werror -static -O2 -pthread userland/c/cache-room.c -o "$work/root/bin/cache-room"
cat >"$work/manifest.toml" <<'TOML'
cache_mib = 1

[program.app]
command = ["/bin/cache-room"]
profile = "unrestricted"
port = 3000
machine_stats = true

[server.app]
server_name = ["app.test"]
proxy_pass = "app"

[location.app]
server = "app"
path = "/"
stale_on_error = "5m"
TOML
export ROOTFS=$work/root MANIFEST=$work/manifest.toml MEMORY=${MEMORY:-1G} TIMEOUT=${TIMEOUT:-240} APP_PORT=80
start_server cache-room
trap cleanup EXIT
port=$((HOST_PORT + 2))
for ((i = 0; i < 120; i++)); do
    curl -sf --max-time 2 -H 'Host: app.test' "http://127.0.0.1:$port/stats" >/dev/null && break
    sleep 1
done
((i < 120)) || fail "программа не отвечает"
log_has "response cache: 1 MiB (256 frames), objects up to 256 KiB" || fail "кэш не включён"
python3 -I - "$port" <<'PY' || fail "счёт страниц кэша"
import http.client, re, socket, sys, threading, time
port = int(sys.argv[1])
failed = False

def check(ok, text):
    global failed
    print(("ok   " if ok else "FAIL ") + text, flush=True)
    failed |= not ok

def get(path):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    c.request("GET", path, headers={"Host": "app.test"})
    r = c.getresponse()
    data = r.read()
    c.close()
    return r.status, data

def stats():
    """Записей, страниц у записей и страниц занято."""
    text = get("/stats")[1].decode()
    n = re.search(r"entries (\d+)\nframes (\d+) of 256 \(in use with evicted: (\d+)\)", text)
    return tuple(map(int, n.groups()))

def until(want, seconds=10):
    end = time.monotonic() + seconds
    while not want(now := stats()) and time.monotonic() < end:
        time.sleep(0.2)
    return now

def purge():
    get("/purge")
    return until(lambda s: s == (0, 0, 0))

def cost(kind, pad):
    if purge() != (0, 0, 0):
        return None
    get(f"/{kind}/{pad:04}/016384/0000")
    return until(lambda s: s[0] == 1)

wrong, seen = [], set()
# Заголовок с дописанной длиной переходит за 2 КиБ, а без неё — ещё нет.
for pad in range(1920, 2024, 6):
    sized, chunked = cost("s", pad), cost("c", pad)
    seen.add(sized)
    if sized is None or sized[0] != 1 or sized != chunked:
        wrong.append((pad, sized, chunked))
check(not wrong and len(seen) == 2, f"тело без длины стоит столько же, сколько с ней: страниц {sorted(seen)}, разошлись {wrong}")

# Три четверти бюджета заняты. 240 КиБ и байт: следующий кусок тела больше
# предела ответа, а с принятым бюджет полон.
purge()
for pad, size in [(1, 240000), (2, 240000), (3, 240000), (4, 60000)]:
    get(f"/f/{pad:04}/{size:06}/0000")
full = until(lambda s: s[0] == 4)
slow = threading.Thread(target=get, args=("/c/0000/245761/8000",))
slow.start()
time.sleep(3)
held = stats()
get("/c/0001/050000/0000")
second = until(lambda s: s[0] == 5, 3)
check(slow.is_alive() and full[0] == 4 and held == full, f"место ответа, который не поместился, свободно до конца его передачи: было {full}, стало {held}")
check(slow.is_alive() and second[0] == 5, f"другой ответ за это время сохранён: записей {second[0]}")
slow.join()
check(until(lambda s: s == second, 3) == second, "конец первого ответа счёта не меняет")

# Клиент не читает: запись держит только его отдача.
purge()
get("/f/0000/240000/0000")
stored = until(lambda s: s[0] == 1)
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
s.connect(("127.0.0.1", port))
s.sendall(b"GET /f/0000/240000/0000 HTTP/1.1\r\nHost: app.test\r\n\r\n" * 20)
time.sleep(2)
get("/purge")
held = until(lambda s: s[0] == 0)
check(stored[2] > 50 and held[0] == 0 and held[2] == stored[2], f"удалённая запись занимает место, пока её отдают: {stored[2]}, затем {held}")
s.close()
left = until(lambda s: s[2] == 0, 20)
check(left[2] == 0, f"отдача кончилась — занято {left[2]}")
sys.exit(failed)
PY
log_lacks 'panicked at' || fail "ядро упало"
echo "ok   cache-room"
