#!/usr/bin/env bash
# Разгрузка контрольных сумм TCP при отправке у virtio-net, IPv4 и IPv6: сеть —
# TAP с заголовком virtio-net (пользовательская сеть QEMU разгрузку не
# предлагает). Права не нужны: TAP создаётся в своём пространстве имён.
#   - скачивание /test/stream по IPv4 и IPv6 целиком;
#   - в поле суммы каждого сегмента с данными — сумма псевдозаголовка: полную
#     досчитывает устройство, ядро WS-OS по данным не проходит. Linux такой
#     кадр с TAP принимает без проверки, поэтому её делает этот тест.
#   - приём: суммы сегментов от хоста считает устройство (rx_csum_device), а
#     сегмент с неверной суммой без вывода устройства отбрасывает ядро;
#   - UDP от хоста приходит с недосчитанной суммой: адрес выдаёт DHCP хоста.
# С WSOS_NET_TSO=0 при сборке — наоборот: суммы полные и верные, а на приёме
# их проверяет ядро.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ ${1:-} != inside ]]; then
    unshare -Urn true 2>/dev/null || { echo "skip net-csum: нет пространств имён пользователя"; exit 0; }
    [[ -w /dev/net/tun ]] || { echo "skip net-csum: нет /dev/net/tun"; exit 0; }
    mkdir -p out
    cat >out/test-net-csum.toml <<'EOF'
dhcp = true
ipv6_address = "2001:db8:5::15/64"
EOF
    MANIFEST=out/test-net-csum.toml WSOS_TEST_ROUTES=1 WSOS_TRUST_GATEWAY=1 OUT=out/test-net-csum.img \
        tools/build.sh >/dev/null || { echo "FAIL net-csum: сборка образа"; exit 1; }
    exec unshare -Urn "$0" inside
fi
source tools/qemu-server.sh
ip link set lo up
ip tuntap add dev wsos0 mode tap vnet_hdr
ip addr add 10.0.2.2/24 dev wsos0
ip addr add 2001:db8:5::2/64 dev wsos0 nodad
ip link set wsos0 up
export NETDEV=tap,id=n0,ifname=wsos0,script=no,downscript=no,vnet_hdr=on
offload=${WSOS_NET_TSO:-1}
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
start_server net-csum out/test-net-csum.img
trap 'kill $dhcp $qemu 2>/dev/null || true' EXIT
grep -aq "net: dhcp: ip 10.0.2.15/24" "$log" || fail "нет адреса от DHCP: $(grep -a 'net:' "$log")"
if [[ $offload != 0 ]]; then
    grep -a "transmit offload\|receive checksums" "$log" || fail "нет строк о разгрузке"
fi
python3 -I - "$offload" <<'EOF' || fail "контрольные суммы"
import collections, socket, struct, sys, threading, time, urllib.request
partial = sys.argv[1] != "0"
SIZE = 4_000_000
raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 64 << 20)
raw.bind(("wsos0", 0))
raw.settimeout(0.5)
seen = collections.Counter()
done = threading.Event()

def fold(data):
    data += b"\0" * (len(data) % 2)
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return s

def sniff():
    while True:
        try:
            f = raw.recv(1 << 17)
        except TimeoutError:
            if done.is_set():
                return
            continue
        kind = f[12:14]
        if kind == b"\x08\x00" and f[23] == 6:
            l4, end, addrs = 14 + (f[14] & 15) * 4, 14 + struct.unpack("!H", f[16:18])[0], f[26:34]
        elif kind == b"\x86\xdd" and f[20] == 6:
            l4, end, addrs = 54, 54 + struct.unpack("!H", f[18:20])[0], f[22:54]
        else:
            continue
        seg = f[l4:end]
        if struct.unpack("!H", seg[:2])[0] != 8080 or len(seg) <= (seg[12] >> 4) * 4:
            continue
        pseudo = fold(addrs + struct.pack("!II", len(seg), 6))
        got = struct.unpack("!H", seg[16:18])[0]
        what = "псевдозаголовок" if got == pseudo else "полная" if fold(seg + struct.pack("!H", pseudo)) == 0xffff and len(seg) % 2 == 0 \
            or fold(struct.pack("!H", pseudo) + seg) == 0xffff else "неверная"
        seen["IPv4" if len(addrs) == 8 else "IPv6", what] += 1

t = threading.Thread(target=sniff)
t.start()
ok = True
for host in ("10.0.2.15", "[2001:db8:5::15]"):
    body = urllib.request.urlopen(f"http://{host}:8080/test/stream/{SIZE}", timeout=60).read()
    ok &= len(body) == SIZE
    print(f"     {host}: {len(body)} байт")
time.sleep(1)
done.set()
t.join()
print("    ", dict(seen))
want = "псевдозаголовок" if partial else "полная"
for family in ("IPv4", "IPv6"):
    other = sum(n for (f, w), n in seen.items() if f == family and w != want)
    # Кадр — до 48 КиБ, в обоих семействах: на 4 МБ их меньше сотни.
    ok &= seen[family, want] >= 50 and other == 0
    ok &= not partial or seen[family, want] < 400

metrics = dict(line.rsplit(" ", 1) for line in urllib.request.urlopen("http://10.0.2.15:8080/metrics", timeout=10).read().decode().splitlines()
               if line and not line.startswith("#"))
checked = int(metrics["rx_csum_device"])
print(f"     сегментов, проверенных устройством: {checked}")
ok &= checked >= 100 if partial else checked == 0

# SYN мимо стека хоста: вывода устройства о сумме нет, решает ядро.
guest = next(line.split()[3] for line in open("/proc/net/arp") if line.startswith("10.0.2.15 "))
src, dst = socket.inet_aton("10.0.2.2"), socket.inet_aton("10.0.2.15")
raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
raw.bind(("wsos0", 0))
raw.settimeout(0.5)
mac = raw.getsockname()[4]
for port, spoil in ((40001, 0x1234), (40002, 0)):
    seg = bytearray(struct.pack("!HHIIBBHHH", port, 8080, 7, 0, 5 << 4, 2, 1024, 0, 0))
    seg[16:18] = struct.pack("!H", (0xffff - fold(src + dst + struct.pack("!II", len(seg), 6) + bytes(seg))) ^ spoil)
    ip = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(seg), 1, 0, 64, 6, 0, src, dst))
    ip[10:12] = struct.pack("!H", 0xffff - fold(bytes(ip)))
    raw.send(bytes.fromhex(guest.replace(":", "")) + mac + b"\x08\x00" + bytes(ip) + bytes(seg))
    answered, until = False, time.time() + 2
    while time.time() < until and not answered:
        try:
            f = raw.recv(2048)
        except TimeoutError:
            continue
        answered = f[23] == 6 and f[34:38] == struct.pack("!HH", 8080, port)
    print(f"     SYN с {'неверной' if spoil else 'верной'} суммой: {'ответ' if answered else 'без ответа'}")
    ok &= answered == (not spoil)
sys.exit(not ok)
EOF
echo "ok   net-csum: суммы TCP по IPv4 и IPv6 считает $([[ $offload == 0 ]] && echo "ядро" || echo "устройство")"
