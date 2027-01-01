#!/usr/bin/env bash
# Несколько процессов HTTP у входной точки (kernel/src/gateway/ring3.rs,
# WSOS_HTTP_PROCS) в QEMU. Один из двух процессов падает раз за разом, и пауза
# перед его запуском растёт до секунд. В это время:
#   - соединение, которое ведёт другой процесс, живёт и отвечает;
#   - новые соединения отвечают сразу, не дожидаясь перезапуска;
#   - соединения, которых упавший не успел взять, переходят живому: обрывается
#     только то, что он уже вёл, и ни одно не висит;
#   - живой полон, и соединение ждёт у остановленного: место у живого
#     освободилось — ответ сразу, а не после перезапуска.
# Кэш ответов у каждого процесса свой: сброс — от программы и с консоли —
# выполняют все, кто работает, а упавшего команда не ждёт.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip http-procs: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
keys=out/test-http-procs-ssh
rm -rf "$keys"
mkdir -p "$keys"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
source tools/qemu-server.sh
export ROOTFS=$rootfs MEMORY=2G CPU=max TIMEOUT=400 SMP=${SMP:-2} WSOS_HTTP_PROCS=2
APP_PORT=3000 WSOS_INIT="/bin/bun /app/load.js" start_server http-procs
app_port=$((HOST_PORT + 2))
for ((i = 0; i < 120; i++)); do
    curl --silent --fail --max-time 5 "http://127.0.0.1:$app_port/" >/dev/null && break
    sleep 1
done
[[ $(metric gw_http_starts) == 2 ]] || fail "процессов HTTP запущено: $(metric gw_http_starts), а не 2"
console() {
    timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
# cached ШАГ — запрос к одному адресу через оба процесса (соединения достаются
# им по очереди); ШАГ: fill — положить в оба, purge — сбросить из программы,
# fresh — у обоих ответ новый.
cached() {
    python3 -I - "$app_port" "$1" "$log.cached" <<'PY'
import http.client, sys
port, step, seen = int(sys.argv[1]), sys.argv[2], sys.argv[3]
conns = [http.client.HTTPConnection("127.0.0.1", port, timeout=20) for _ in range(2)]
def get(c, path):
    c.request("GET", path)
    r = c.getresponse()
    return r.read().decode(), r.getheader("x-cache")
for c in conns:
    c.connect()
    assert get(c, "/")[0], "соединение не досталось процессу"
path = "/cached?ttl=600&k=procs"
if step == "purge":
    assert get(conns[0], "/purge?path=/cached*")[0] == "purged\n", "сброс из программы"
answers = [get(c, path) for c in conns]
again = [get(c, path) for c in conns]
assert [a[0] for a in again] == [a[0] for a in answers] and all(a[1] == "hit" for a in again), f"не из кэша: {again}"
assert answers[0][0] != answers[1][0], f"оба соединения у одного процесса: {answers}"
now = {a[0] for a in answers}
if step != "fill":
    old = set(open(seen).read().split("|"))
    assert not now & old, f"{step}: процесс отдал сброшенный ответ: было {old}, стало {now}"
open(seen, "w").write("|".join(now))
PY
}
cached fill || fail "кэш у каждого процесса"
cached purge || fail "сброс кэша из программы"
out=$(console purge '/cached*')
[[ $out == "purged 2" ]] || fail "сброс с консоли: $out, а не из двух кэшей"
cached fresh || fail "сброс кэша с консоли"
entries=$(metric gw_cache_entries)
((entries >= 2)) || fail "записей в двух кэшах: $entries"
python3 -I - "$app_port" "$url/metrics" "$log" <<'PY' || fail "смерть одного процесса из двух"
import re, socket, sys, threading, time, urllib.request
port, metrics, log = int(sys.argv[1]), sys.argv[2], sys.argv[3]
LIMIT = 2.5  # ответ живого процесса; пауза упавшего к концу — 5 с

def starts():
    text = urllib.request.urlopen(metrics, timeout=20).read().decode()
    return next(int(l.split()[1]) for l in text.splitlines() if l.startswith("gw_http_starts "))

def get(s, path, limit=20):
    """Код ответа, 0 — соединение оборвано, None — нет ответа за limit с."""
    s.settimeout(limit)
    data = b""
    try:
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
        while b"\r\n\r\n" not in data:
            chunk = s.recv(65536)
            if not chunk:
                return 0
            data += chunk
        head, _, body = data.partition(b"\r\n\r\n")
        size = next(int(l.split(b":")[1]) for l in head.split(b"\r\n") if l.lower().startswith(b"content-length:"))
        while len(body) < size:
            body += s.recv(65536)
    except (ConnectionError, BrokenPipeError):
        return 0
    except TimeoutError:
        return None
    return int(head.split()[1])

def moved():
    found = re.findall(rb"given to others: (\d+)", open(log, "rb").read())
    return sum(map(int, found))

def connect():
    return socket.create_connection(("127.0.0.1", port), timeout=20)

first, kept = connect(), connect()
assert (get(first, "/"), get(kept, "/")) == (200, 200), "до падений"
victim, dead_total = first, 0
for n in range(30):
    # Успеет ли процесс взять соединение, решает случай: падений столько, чтобы
    # хоть одно перешло живому.
    if n >= 9 and moved():
        break
    before = starts()
    results = [None] * 24
    # Через раз — все сразу, а падение посередине: с паузами процесс успевает
    # взять каждое, и переходить живому нечему.
    burst = n % 2 == 1 or n >= 9
    def one(i):
        time.sleep(0 if burst else i * 0.002)
        with connect() as s:
            results[i] = get(s, "/", LIMIT)
    threads = [threading.Thread(target=one, args=(i,)) for i in range(len(results))]
    for t in threads[:12]: t.start()
    if burst:
        victim.sendall(b"GET /test/kill-http HTTP/1.1\r\nHost: localhost\r\n\r\n")
    for t in threads[12:]: t.start()
    killed = get(victim, "/test/kill-http")
    for t in threads: t.join()
    assert killed == 0, f"падение {n}: процесс ответил {killed}"
    dead = results.count(0)
    dead_total += dead
    assert set(results) <= {0, 200}, f"падение {n}: {results}"
    assert dead <= len(results) // 2 + 2, f"падение {n}: оборвано {dead}"
    # Процесса нет, а новые соединения и прежнее другого процесса живут.
    for _ in range(5):
        with connect() as s:
            assert get(s, "/", LIMIT) == 200, f"падение {n}: новое соединение ждало перезапуска"
    assert get(kept, "/", LIMIT) == 200, f"падение {n}: оборвано соединение другого процесса"
    if n == 8:
        assert starts() == before, "процесс перезапущен раньше паузы: проверка ничего не проверила"
    late = time.time() + 30
    while starts() == before:
        assert time.time() < late, f"падение {n}: процесс не перезапущен"
        time.sleep(0.05)
    # У нового процесса соединений меньше: следующее достаётся ему.
    victim = connect()
    assert get(victim, "/") == 200
print(f"оборвано вместе с процессом: {dead_total}")
PY
# Один процесс упал и ждёт запуска: сброс его не ждёт.
cached fill || fail "кэш после падений"
curl --silent --max-time 10 "http://127.0.0.1:$app_port/test/kill-http" >/dev/null || true
out=$(console purge '/cached*')
[[ $out == "purged 1" ]] || fail "сброс при одном живом процессе: $out"
moved=$(grep -ao 'given to others: [0-9]*' "$log" | awk '{n += $NF} END {print n + 0}')
((moved > 0)) || fail "ни одно непринятое соединение не перешло живому процессу"
curl --silent --fail --max-time 10 "http://127.0.0.1:$app_port/" >/dev/null || fail "ответ в конце"
grep -aq "lock order inversion" "$log" && fail "нарушен порядок замков"
kill "$qemu"
wait "$qemu" 2>/dev/null || true
cp "$log" "$log.boot1"
# Мало мест: процесс заполняется несколькими соединениями.
WSOS_GATEWAY_CONNS=8 APP_PORT=3000 WSOS_INIT="/bin/bun /app/load.js" start_server http-procs
for ((i = 0; i < 120; i++)); do
    curl --silent --fail --max-time 5 "http://127.0.0.1:$app_port/" >/dev/null && break
    sleep 1
done
python3 -I - "$app_port" "$url/metrics" <<'PY' || fail "полный живой процесс"
import socket, sys, time, urllib.request
port, metrics = int(sys.argv[1]), sys.argv[2]

def starts():
    text = urllib.request.urlopen(metrics, timeout=20).read().decode()
    return next(int(l.split()[1]) for l in text.splitlines() if l.startswith("gw_http_starts "))

def ask(s, path):
    s.sendall(f"GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())

def answered(s, limit):
    s.settimeout(limit)
    try:
        return s.recv(65536).startswith(b"HTTP/1.1 200")
    except TimeoutError:
        return False

def connect():
    s = socket.create_connection(("127.0.0.1", port), timeout=20)
    ask(s, "/")
    return s

kept = connect()
assert answered(kept, 20), "до падений"
for n in range(9):
    # Соединение достаётся процессу, у которого их меньше, — не тому, где kept.
    victim = connect()
    assert answered(victim, 20), f"падение {n}"
    before = starts()
    ask(victim, "/test/kill-http")
    victim.settimeout(20)
    try:
        victim.recv(1)
    except ConnectionError:
        pass
    victim.close()
    if n == 8:
        break
    while starts() == before:
        time.sleep(0.05)
# Пауза перед запуском — 5 с. Живой заполняется, очередное ждёт у остановленного.
living = [kept]
for _ in range(8):
    s = connect()
    if not answered(s, 0.7):
        break
    living.append(s)
else:
    raise AssertionError("у живого процесса нет предела: проверять нечего")
living.pop().close()
began = time.time()
assert answered(s, 1.5), "место освободилось, а соединение ждёт перезапуска"
took = time.time() - began
assert starts() == before, "процесс перезапущен раньше паузы: проверка ничего не проверила"
print(f"живой вёл {len(living) + 1}, ждавшее получило ответ через {took:.2f} с")
PY
echo "ok   http-procs: перешло живому: $moved"

rm -rf "$keys"
