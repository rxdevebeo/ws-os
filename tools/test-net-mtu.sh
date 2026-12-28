#!/usr/bin/env bash
# MTU, который virtio-net советует машине (VIRTIO_NET_F_MTU; в QEMU — host_mtu),
# по IPv4 и IPv6. Сеть за хостом бывает уже Ethernet (туннели облаков и
# кластеров, 1450), а клиент с MTU 1500 об этом не знает: пакет крупнее пути
# теряется, если не дошёл ответ ICMP. Поэтому и наш MSS, и наши пакеты — под
# совет устройства:
#   1450   MSS 1410 и 1390, ни одного пакета крупнее 1450;
#   нет    обычный Ethernet, 1500;
#   9000   тоже 1500: буферы ядра под обычный кадр;
#   1200   1280, наименьший для IPv6, и предупреждение в логе.
# Сеть — TAP с заголовком virtio-net (как в tools/test-net-csum.sh): сегменты
# режет устройство, и размер виден в gso_size. Права не нужны, случаи идут
# одновременно, каждый в своём пространстве имён.
#   CASES  случаи, по умолчанию все: "1450 none 9000 1200"
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ ${1:-} != inside ]]; then
    unshare -Urn true 2>/dev/null || { echo "skip net-mtu: нет пространств имён пользователя"; exit 0; }
    [[ -w /dev/net/tun ]] || { echo "skip net-mtu: нет /dev/net/tun"; exit 0; }
    mkdir -p out
    cat >out/test-net-mtu.toml <<'EOF'
dhcp = false
ipv4_address = "10.0.2.15/24"
ipv6_address = "2001:db8:5::15/64"
EOF
    MANIFEST=out/test-net-mtu.toml WSOS_TEST_ROUTES=1 WSOS_TRUST_GATEWAY=1 OUT=out/test-net-mtu.img \
        tools/build.sh >/dev/null || { echo "FAIL net-mtu: сборка образа"; exit 1; }
    declare -A runs
    for advised in ${CASES:-1450 none 9000 1200}; do
        cp out/test-net-mtu.img "out/test-net-mtu-$advised.img"
        unshare -Urn "$0" inside "$advised" >"out/test-net-mtu-$advised.out" 2>&1 &
        runs[$advised]=$!
    done
    rc=0
    for advised in "${!runs[@]}"; do
        wait "${runs[$advised]}" || rc=1
        cat "out/test-net-mtu-$advised.out"
        rm -f "out/test-net-mtu-$advised.img"
    done
    ((rc == 0)) && echo "ok   net-mtu"
    exit $rc
fi
advised=$2
case $advised in
    none) want=1500 ;;
    *) want=$((advised > 1500 ? 1500 : advised < 1280 ? 1280 : advised)) ;;
esac
source tools/qemu-server.sh
ip link set lo up
ip tuntap add dev wsos0 mode tap vnet_hdr
ip addr add 10.0.2.2/24 dev wsos0
ip addr add 2001:db8:5::2/64 dev wsos0 nodad
ip link set wsos0 up
export NETDEV=tap,id=n0,ifname=wsos0,script=no,downscript=no,vnet_hdr=on
[[ $advised == none ]] || export NIC=virtio-net-pci,host_mtu=$advised
start_server "net-mtu-$advised" "out/test-net-mtu-$advised.img"
case $advised in
    none) log_lacks "the device advises" || fail "совет, которого не было" ;;
    1200) log_has "WARNING: virtio-net: the device advises MTU 1200, using 1280" || fail "нет предупреждения" ;;
    *) log_has "virtio-net: MTU $want, the device advises $advised" || fail "MTU не взят" ;;
esac
python3 -I - "$want" <<'EOF' || fail "размер пакетов"
import socket, struct, subprocess, sys, threading, time, urllib.request
want = int(sys.argv[1])
SIZE = 2_000_000
raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
raw.setsockopt(263, 15, 1)  # SOL_PACKET, PACKET_VNET_HDR: перед кадром — gso_size
raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 64 << 20)
raw.bind(("wsos0", 0))
raw.settimeout(0.5)
host = raw.getsockname()[4]
mss, largest, cut = {}, {"IPv4": 0, "IPv6": 0}, 0
done = threading.Event()

def sniff():
    global cut
    while True:
        try:
            f = raw.recv(1 << 17)
        except TimeoutError:
            if done.is_set():
                return
            continue
        gso_type, gso_size, f = f[1], struct.unpack("=H", f[4:6])[0], f[10:]
        if f[6:12] == host:
            continue
        if f[12:14] == b"\x08\x00":
            family, proto, l4, end = "IPv4", f[23], 14 + (f[14] & 15) * 4, 14 + struct.unpack("!H", f[16:18])[0]
        elif f[12:14] == b"\x86\xdd":
            family, proto, l4, end = "IPv6", f[20], 54, 54 + struct.unpack("!H", f[18:20])[0]
        else:
            continue
        size = end - 14
        if proto == 6:
            data = l4 + (f[l4 + 12] >> 4) * 4
            if f[l4 + 13] & 0x12 == 0x12:
                at = l4 + 20
                while at < data and f[at] not in (0, 2):
                    at += 1 if f[at] == 1 else f[at + 1]
                mss[family] = struct.unpack("!H", f[at + 2:at + 4])[0]
            if gso_type:
                size, cut = data - 14 + gso_size, cut + 1
        largest[family] = max(largest[family], size)

t = threading.Thread(target=sniff)
t.start()
ok = True
for address in ("10.0.2.15", "[2001:db8:5::15]"):
    body = urllib.request.urlopen(f"http://{address}:8080/test/stream/{SIZE}", timeout=60).read()
    ok &= len(body) == SIZE
# Запрос крупнее MTU: ответ не должен выйти за него.
for address in ("10.0.2.15", "2001:db8:5::15"):
    subprocess.run(["ping", "-c1", "-W2", "-s", "1452", address], stdout=subprocess.DEVNULL)
time.sleep(1)
done.set()
t.join()
print(f"     ждём {want}: MSS {mss}, наибольший пакет {largest}, кадров под разрезание {cut}")
ok &= mss == {"IPv4": want - 40, "IPv6": want - 60} and cut > 0
# Полный сегмент ровно под MTU: меньше — потеря скорости, больше — потеря пакета.
ok &= largest == {"IPv4": want, "IPv6": want}
sys.exit(not ok)
EOF
echo "ok   net-mtu: устройство советует $advised — MTU $want"
