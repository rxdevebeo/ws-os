#!/usr/bin/env bash
# Загрузка файла на сервер через входную точку в QEMU: сеть — TAP с задержкой
# 20 мс (tc netem) и, во второй части, с потерями. Клиент за время пути передаёт
# не больше окна приёма, поэтому с постоянным буфером в 8 КиБ выходило бы
# ~400 КБ/с; соединение, которое шлёт много подряд, получает большой буфер
# (kernel/src/net/txbuf.rs, `config::RX_GROW`).
#   - POST 8 МиБ доходит целиком (SHA-256 считает программа), быстрее 2 МБ/с;
#   - то же при потере 1% пакетов: дыры переживают рост буфера;
#   - короткие запросы большой буфер не берут (rx_grown не растёт);
#   - 40 загрузок сразу доходят целиком, даже если на всех больших буферов не
#     хватило (rx_grow_denied).
#   - 400 коротких тел `chunked` подряд (их нельзя повторить, как и большие):
#     каждое открывает новое соединение с программой, и свободные не должны занять всю её кучу (96 КиБ на каждое,
#     `gateway::idle_make_room`): раньше после ~80 программа переставала отвечать.
#   - программа отказала (413) и закрыла соединение, пока тело ещё идёт:
#     клиент получает её ответ, а не 502.
# RX_GROW_OFF=1 — для сравнения: без роста, скорость только печатается.
set -euo pipefail
cd "$(dirname "$0")/.."
# Отладочная сборка под TCG принимает 3 МБ/с: адаптивный предел входной точки
# считает программу медленной и отвечает 503.
export APP_PORT=3000 MEMORY=2G CPU=max PROFILE=release
if [[ ${1:-} != inside ]]; then
    BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
    [[ -x $BUN ]] || { echo "skip upload: нет $BUN"; exit 0; }
    unshare -Urn true 2>/dev/null || { echo "skip upload: нет пространств имён пользователя"; exit 0; }
    mkdir -p out
    cat >out/test-upload.toml <<'EOF'
dhcp = true

[program.app]
command = ["/bin/bun", "/app/load.js"]
profile = "bun"
port = 3000

[program.refuse]
command = ["/bin/bun", "/app/refuse.js"]
profile = "bun"
port = 3001
EOF
    [[ ${RX_GROW_OFF:-0} == 1 ]] && export WSOS_RX_GROW_KIB=0
    ROOTFS=$(BUN=$BUN tools/bun-rootfs.sh) MANIFEST=out/test-upload.toml WSOS_TEST_ROUTES=1 WSOS_TRUST_GATEWAY=1 \
        OUT=out/test-upload.img tools/build.sh >/dev/null || { echo "FAIL upload: сборка образа"; exit 1; }
    exec unshare -Urn "$0" inside
fi
source tools/qemu-server.sh
ip link set lo up
ip tuntap add dev wsos0 mode tap vnet_hdr
ip addr add 10.0.2.2/24 dev wsos0
ip link set wsos0 up
export NETDEV=tap,id=n0,ifname=wsos0,script=no,downscript=no,vnet_hdr=on
python3 -I - <<'EOF' &
import socket, struct
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"wsos0")
s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
s.bind(("", 67))
gw, ip = socket.inet_aton("10.0.2.2"), socket.inet_aton("10.0.2.15")
while True:
    m = s.recv(2048)
    at, kind = 240, None
    while at < len(m) and m[at] != 255:
        if m[at] == 0:
            at += 1
            continue
        if m[at] == 53:
            kind = m[at + 2]
        at += 2 + m[at + 1]
    if kind not in (1, 3):
        continue
    s.sendto(struct.pack("!BBBB4sHH4s4s4s4s16s64s128s", 2, 1, 6, 0, m[4:8], 0, 0x8000, b"", ip, gw, b"", m[28:44], b"", b"")
             + b"\x63\x82\x53\x63" + bytes([53, 1, 2 if kind == 1 else 5, 54, 4]) + gw
             + bytes([51, 4, 0, 1, 0, 0, 1, 4, 255, 255, 255, 0, 3, 4]) + gw + b"\xff", ("255.255.255.255", 68))
EOF
dhcp=$!
start_server upload out/test-upload.img
trap 'kill $dhcp $qemu 2>/dev/null || true' EXIT
for _ in $(seq 60); do curl -sf -o /dev/null --max-time 3 http://10.0.2.15:3000/ && break; sleep 1; done
python3 -I - "${RX_GROW_OFF:-0}" <<'EOF' || fail "загрузка"
import collections, hashlib, http.client, os, socket, subprocess, sys, threading, time
off = sys.argv[1] == "1"
failed = False

def check(what, ok, detail):
    global failed
    failed |= not ok
    print(("ok  " if ok else "FAIL"), f"upload: {what}" + ("" if ok else f": {detail}"), flush=True)

def metric(name):
    c = http.client.HTTPConnection("10.0.2.15", 8080, timeout=20)
    c.request("GET", "/metrics")
    return next((int(l.split()[1]) for l in c.getresponse().read().decode().splitlines() if l.startswith(name + " ")), None)

def post(c, body):
    c.request("POST", "/echo", body)
    return c.getresponse().read().decode() == f"{len(body)} {hashlib.sha256(body).hexdigest()}\n"

def conn():
    return http.client.HTTPConnection("10.0.2.15", 3000, timeout=120)

def netem(opts):
    subprocess.run(["tc", "qdisc", "replace", "dev", "wsos0", "root", "netem", *opts.split()], check=True)

netem("delay 20ms limit 100000")
c = conn()
for _ in range(60):
    c.request("GET", "/")
    c.getresponse().read()
check("60 коротких запросов большой буфер не взяли", not metric("rx_grown"), metric("rx_grown"))
netem("delay 0ms limit 100000")
part = os.urandom(1 << 10)
reply = f"{len(part)} {hashlib.sha256(part).hexdigest()}\n"
slow = []

def series():
    c = conn()
    for _ in range(100):
        started = time.time()
        try:
            c.request("POST", "/echo", iter([part]), {"Transfer-Encoding": "chunked"}, encode_chunked=True)
            r = c.getresponse()
            got = r.read().decode()
            ok = r.status == 200 and got == reply or (r.status, got[:80])
        except Exception as e:
            ok, c = type(e).__name__, conn()
        if ok is not True or time.time() - started > 3:
            slow.append((ok, round(time.time() - started, 1)))

threads = [threading.Thread(target=series) for _ in range(4)]
[t.start() for t in threads]
[t.join() for t in threads]
check("400 тел chunked подряд: ни одно не ждало памяти программы", not slow, (len(slow), slow[:5]))
big = os.urandom(8 << 20)
for what, opts in (("20 мс", "delay 20ms limit 100000"), ("20 мс, потери 1%", "delay 20ms loss 1% limit 100000")):
    netem(opts)
    started = time.time()
    ok = post(conn(), big)
    speed = len(big) / (time.time() - started) / 1e6
    print(f"     {what}: {speed:.1f} МБ/с")
    check(f"8 МиБ, {what}: целы" + ("" if off or "потери" in what else ", быстрее 2 МБ/с"), ok and (off or "потери" in what or speed > 2), f"{ok} {speed:.2f}")
netem("delay 0ms limit 100000")

def refused():
    s = socket.create_connection(("10.0.2.15", 3001), 20)
    body = bytes(2 << 20)

    def send():
        try:
            s.sendall(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
        except OSError:
            pass

    t = threading.Thread(target=send)
    t.start()
    got = b""
    try:
        while part := s.recv(4096):
            got += part
    except OSError as e:
        got += type(e).__name__.encode()
    t.join()
    s.close()
    whole = got.startswith(b"HTTP/1.1 413 ") and got.endswith(b"\r\n\r\nbig")
    return "413" if whole else got[:60]

for _ in range(30):
    if refused() == "413":
        break
    time.sleep(1)
answers = collections.Counter(refused() for _ in range(20))
check("отказ программы посреди тела доходит до клиента", answers == {"413": 20}, answers)
netem("delay 20ms limit 100000")
small = os.urandom(1 << 20)
good = []
threads = [threading.Thread(target=lambda: good.append(post(conn(), small))) for _ in range(40)]
[t.start() for t in threads]
[t.join() for t in threads]
check("40 загрузок по 1 МиБ сразу: все целы", good == [True] * 40, good)
print(f"     rx_grown {metric('rx_grown')}, rx_grow_denied {metric('rx_grow_denied')}")
check("большой буфер брали" if not off else "большой буфер не брали", bool(metric("rx_grown")) != off, metric("rx_grown"))
sys.exit(failed)
EOF
log_lacks "EXCEPTION\|panic" || fail "ошибка в логе ядра"
log_lacks "app: exited" || fail "программа упала"
exit 0
