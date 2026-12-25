#!/usr/bin/env bash
# Отправка из программы на другую машину в QEMU: сеть — TAP с задержкой 20 мс
# (tc netem). За время пути уходит не больше буфера отправки: с постоянными
# 64 КиБ выходило бы 3 МБ/с. Соединение, которое шлёт много подряд, получает
# большой буфер (kernel/src/net/txbuf.rs, `config::OUT_TX_GROW`).
#   - короткая отправка большого буфера не берёт;
#   - 32 МиБ доходят целыми и быстрее 6 МБ/с;
#   - 8 МиБ одной записью соседней машине: целы, первый вызов берёт не меньше
#     4 МиБ (`config::OUT_TX_BULK`);
#   - то же при потере 1% пакетов в обратную сторону — целыми;
#   - 40 отправок сразу доходят целыми, даже если больших буферов на всех не
#     хватило; потом буферы возвращены.
# OUT_TX_GROW_OFF=1 — для сравнения: без роста, скорость только печатается.
set -euo pipefail
cd "$(dirname "$0")/.."
export APP_PORT=3000 MEMORY=1G CPU=max SMP=${SMP:-2} PROFILE=release
if [[ ${1:-} != inside ]]; then
    unshare -Urn true 2>/dev/null || { echo "skip out-send: нет пространств имён пользователя"; exit 0; }
    mkdir -p out
    work=$(mktemp -d out/test-out-send.XXXXXX)
    trap 'rm -rf -- "$work"' EXIT
    mkdir -p "$work/root/bin"
    gcc -Wall -Wextra -Werror -O2 -static -pthread userland/c/out-send.c -o "$work/root/bin/out-send"
    cat >"$work/manifest.toml" <<'EOF'
dhcp = true

[program.out-send]
command = ["/bin/out-send", "10.0.2.2", "7000", "40"]
profile = "unrestricted"
outbound = ["10.0.2.2:7000"]
# 40 соединений сразу и только что закрытые.
kernel_heap_kib = 8192
EOF
    [[ ${OUT_TX_GROW_OFF:-0} != 1 ]] || export WSOS_OUT_TX_GROW_KIB=0
    ROOTFS=$work/root MANIFEST=$work/manifest.toml WSOS_TEST_ROUTES=1 WSOS_TRUST_GATEWAY=1 \
        OUT=out/test-out-send.img tools/build.sh >/dev/null || { echo "FAIL out-send: сборка образа"; exit 1; }
    unshare -Urn "$0" inside
    exit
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
start_server out-send out/test-out-send.img
trap 'kill $dhcp $qemu 2>/dev/null || true' EXIT
python3 -I - "${OUT_TX_GROW_OFF:-0}" <<'EOF' || fail "отправка"
import array, http.client, socket, struct, subprocess, sys, threading, time
off = sys.argv[1] == "1"
failed = False

def check(what, ok, detail=""):
    global failed
    failed |= not ok
    print(("ok  " if ok else "FAIL"), f"out-send: {what}" + ("" if ok else f": {detail}"), flush=True)

def metric(name):
    c = http.client.HTTPConnection("10.0.2.15", 8080, timeout=20)
    c.request("GET", "/metrics")
    return next(int(l.split()[1]) for l in c.getresponse().read().decode().splitlines() if l.startswith(name + " "))

def netem(opts):
    subprocess.run(["tc", "qdisc", "replace", "dev", "wsos0", "root", "netem", *opts.split()], check=True)

door = socket.create_server(("10.0.2.2", 7000), backlog=64)
door.settimeout(60)

def take(s, size, once=0):
    """Просит size байт; скорость или None, если дошло не то."""
    s.settimeout(120)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    started = time.time()
    s.sendall(struct.pack("<I", size // 4 | once << 31))
    got = bytearray()
    while part := s.recv(1 << 20):
        got += part
    spent = time.time() - started
    s.close()
    return size / spent / 1e6 if got == array.array("I", range(size // 4)).tobytes() else None

def one(size):
    return take(door.accept()[0], size)

netem("delay 20ms limit 100000")
before = metric("tx_grown")
for _ in range(20):
    assert one(4096)
check("20 коротких отправок большого буфера не взяли", metric("tx_grown") == before, metric("tx_grown"))
speed = one(32 << 20)
print(f"     20 мс: {speed or 0:.1f} МБ/с, tx_grown {metric('tx_grown')}, tx_widened {metric('tx_widened')}")
check("32 МиБ, 20 мс: целы" + ("" if off else ", быстрее 6 МБ/с"), speed and (off or speed > 6), speed)
check("большой буфер " + ("не брали" if off else "брали"), (metric("tx_grown") > before) != off)
netem("delay 0ms limit 100000")
wide = metric("tx_widened")
speed = take(door.accept()[0], 8 << 20, once=1)
print(f"     рядом, одной записью: {speed or 0:.1f} МБ/с, tx_widened {metric('tx_widened') - wide}")
check("8 МиБ одной записью рядом: целы", speed, speed)
check("широкий буфер " + ("не брали" if off else "брали"), (metric("tx_widened") > wide) != off)
netem("delay 20ms loss 1% limit 100000")
speed = one(8 << 20)
print(f"     20 мс, потери 1%: {speed or 0:.1f} МБ/с")
check("8 МиБ, потери 1%: целы", speed, speed)
netem("delay 20ms limit 100000")
all_ = [door.accept()[0] for _ in range(40)]
good = []
threads = [threading.Thread(target=lambda s=s: good.append(bool(take(s, 2 << 20)))) for s in all_]
[t.start() for t in threads]
[t.join() for t in threads]
print(f"     tx_grow_denied {metric('tx_grow_denied')}")
check("40 отправок по 2 МиБ сразу: все целы", good == [True] * 40, good)
speed = one(32 << 20)
print(f"     после них: {speed or 0:.1f} МБ/с")
check("после них большой буфер снова есть", speed and (off or speed > 6), speed)
sys.exit(failed)
EOF
if [[ ${OUT_TX_GROW_OFF:-0} != 1 ]]; then
    took=$(grep -ao 'one write: [0-9]*' "$log" | tail -n 1 | grep -o '[0-9]*$') || true
    ((${took:-0} >= 4 << 20)) || fail "первый вызов взял ${took:-ничего} из 8 МиБ"
    echo "ok   out-send: первый вызов взял $took из 8388608"
fi
log_lacks "EXCEPTION\|panic" || fail "ошибка в логе ядра"
log_lacks "out-send\[[0-9]*\]: exited" || fail "программа упала"
