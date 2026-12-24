#!/usr/bin/env bash
# Частная сеть в QEMU (kernel/src/net/links.rs, [network.ИМЯ] манифеста): два
# адаптера, «база» — за частным. Публичный сегмент целиком виден стенду.
#   - программа ходит к базе по IPv4 и IPv6 с частных адресов; свой адрес
#     машины — из секрета net/ipv4, остальное — из манифеста; адаптер — по MAC;
#   - правила outbound: другой порт базы — EACCES;
#   - консоль (ssh_allow с частной сетью) — только через частный адаптер;
#   - кадры с частным адресом отправителя в публичном сегменте — без ответа;
#   - частный адаптер отключён посреди запросов: сайт отвечает, новое
#     соединение — сразу ENETUNREACH, старые закрыты; линк вернулся — снова
#     работает; то же без адаптера вовсе;
#   - за всё время в публичный сегмент не ушло ни одного кадра к частным
#     адресам, ARP и NDP в том числе.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
source tools/log.sh
export HOST_PORT=${HOST_PORT:-19860} FIRMWARE=${FIRMWARE:-bios}
APP=$((HOST_PORT + 2)) QMP=$((HOST_PORT + 4)) SSH_PRIVATE=$((HOST_PORT + 5))
LAB=$((HOST_PORT + 6)) LAB_GUEST=$((HOST_PORT + 7)) SSH_PUBLIC=$((HOST_PORT + 1))
work=$PWD/out/test-private-net log=$PWD/out/test-private-net.log
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip private-net: нет $BUN"; exit 0; }
qemu= peer=
trap 'kill ${qemu:-} ${peer:-} 2>/dev/null || true; wait ${qemu:-} ${peer:-} 2>/dev/null || true' EXIT
fail() {
    echo "FAIL private-net: $*, лог: $log"
    exit 1
}

rm -rf "$work"
mkdir -p "$work/ssh" "$work/secrets/net"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$work/ssh/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$work/ssh/client"
cp "$work/ssh/client.pub" "$work/ssh/authorized_keys"
printf '[network.private]\nipv4_address = "10.7.0.15/32"\n' >"$work/secrets/net/ipv4"
ROOTFS=$(BUN=$BUN ROOTFS=$WSOS_TARGET_DIR/rootfs-private-net tools/bun-rootfs.sh)
export ROOTFS
img=$work/wsos.img
DB=$((HOST_PORT + 50))
free_port "$DB"
manifest_ports manifests/private-net.toml 25432 "$DB" >"$work/private-net.toml"
MANIFEST=$work/private-net.toml SECRETS=$work/secrets WSOS_SSH_DIR=$work/ssh WSOS_TEST_ROUTES=1 \
    WSOS_TRUST_GATEWAY=1 OUT=$img tools/build.sh >"$work/build.log" 2>&1 || { tail -20 "$work/build.log"; fail "сборка"; }

# База (порт $DB) и публичный сегмент: каждый кадр приходит сюда. SIGUSR1 —
# подделанные SYN и один настоящий.
python3 -I - "$LAB" "$LAB_GUEST" "$work/seen" "$DB" <<'PY' &
import ipaddress, signal, socket, struct, sys, threading
lab, guest, seen = int(sys.argv[1]), int(sys.argv[2]), open(sys.argv[3], "w", buffering=1)
V4, V6 = ipaddress.ip_network("10.7.0.0/16"), ipaddress.ip_network("fd00:7::/64")
GUEST = bytes.fromhex("525400123456")
wire = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
wire.bind(("127.0.0.1", lab))

def serve(family, addr):
    s = socket.create_server((addr, int(sys.argv[4])), family=family)
    def one(c):
        try:
            c.sendall(b"db\n")
            while c.recv(4096):
                c.sendall(b"pong\n")
        except OSError:
            pass
    while True:
        c, _ = s.accept()
        threading.Thread(target=one, args=(c,), daemon=True).start()

def csum(b):
    if len(b) % 2: b += b"\0"
    n = sum(struct.unpack(f">{len(b)//2}H", b))
    while n >> 16: n = (n & 0xffff) + (n >> 16)
    return ~n & 0xffff

def syn(src, dst, port):
    a, b = socket.inet_aton(src), socket.inet_aton(dst)
    t = struct.pack(">HHIIBBHHH", 40000, port, 1, 0, 5 << 4, 2, 1024, 0, 0)
    t = t[:16] + struct.pack(">H", csum(a + b + struct.pack(">BBH", 0, 6, 20) + t)) + t[18:]
    ip = struct.pack(">BBHHHBBH", 0x45, 0, 40, 1, 0, 64, 6, 0) + a + b
    ip = ip[:10] + struct.pack(">H", csum(ip)) + ip[12:]
    wire.sendto(GUEST + bytes.fromhex("525400999999") + b"\x08\0" + ip + t, ("127.0.0.1", guest))

def forge(*_):
    syn("10.7.0.9", "10.0.2.15", 22)
    syn("10.7.0.9", "10.7.0.15", 22)
    syn("10.0.2.77", "10.7.0.15", 8080)
    syn("10.0.2.77", "10.0.2.15", 8080)

def private(frame):
    kind, p = frame[12:14], frame[14:]
    if kind == b"\x08\0": ips = [p[12:16], p[16:20]]
    elif kind == b"\x08\x06": ips = [p[14:18], p[24:28]]
    elif kind == b"\x86\xdd":
        ips = [p[8:24], p[24:40]]
        if p[6] == 58 and p[40] in (135, 136): ips.append(p[48:64])
    else: return False
    return any(ipaddress.ip_address(i) in (V4 if len(i) == 4 else V6) for i in ips)

# Сам отбор: ARP и NDP о частном адресе — утечка, о публичном — нет.
arp = bytes(12) + b"\x08\x06" + bytes(24)
assert private(arp + socket.inet_aton("10.7.0.1")) and not private(arp + socket.inet_aton("10.0.2.2"))
ns = bytes(12) + b"\x86\xdd" + bytes(6) + b"\x3a" + bytes(33) + b"\x87" + bytes(7)
assert private(ns + socket.inet_pton(socket.AF_INET6, "fd00:7::1")) and not private(ns + bytes(16))

signal.signal(signal.SIGUSR1, forge)
threading.Thread(target=serve, args=(socket.AF_INET, "127.0.0.1"), daemon=True).start()
threading.Thread(target=serve, args=(socket.AF_INET6, "::1"), daemon=True).start()
first = True
while True:
    f = wire.recv(65536)
    if f[6:12] != GUEST: continue
    if first: seen.write("guest\n"); first = False
    if private(f): seen.write(f"LEAK {f[:70].hex()}\n")
    if f[12:14] == b"\x08\x06" and f[38:42] == socket.inet_aton("10.0.2.77"): seen.write("arp 10.0.2.77\n")
PY
peer=$!

boot() { # boot СЕТИ QEMU…: публичная — всегда, частная — аргументами
    QMP_PORT=$QMP IMG=$img MEMORY=3G CPU=max NETDEV="hubport,id=n0,hubid=0" tools/qemu.sh \
        -netdev "user,id=pub,hostfwd=tcp:127.0.0.1:$HOST_PORT-10.0.2.15:8080,hostfwd=tcp:127.0.0.1:$SSH_PUBLIC-10.0.2.15:22,hostfwd=tcp:127.0.0.1:$APP-10.0.2.15:3000" \
        -netdev hubport,id=h1,hubid=0,netdev=pub \
        -netdev "dgram,id=tap,local.type=inet,local.host=127.0.0.1,local.port=$LAB_GUEST,remote.type=inet,remote.host=127.0.0.1,remote.port=$LAB" \
        -netdev hubport,id=h2,hubid=0,netdev=tap "$@" </dev/null >"$log" 2>&1 &
    qemu=$!
    for ((i = 0; i < 240; i++)); do
        curl --silent --fail --max-time 5 "http://127.0.0.1:$APP/" >/dev/null && return 0
        kill -0 "$qemu" 2>/dev/null || fail "QEMU завершился: $(tail -5 "$log")"
        grep -aq "EXCEPTION\|panic" "$log" && fail "ошибка ядра"
        sleep 1
    done
    fail "сайт не отвечает"
}
halt() {
    kill "$qemu" 2>/dev/null
    wait "$qemu" 2>/dev/null || true
    qemu=
}
ask() { # ask ПУТЬ: у адреса без порта — порт базы
    [[ $1 != *host=* || $1 == *port=* ]] || set -- "$1&port=$DB"
    curl --silent --max-time 40 "http://127.0.0.1:$APP/$1"
}
metric() { curl --silent --fail --max-time 5 "http://127.0.0.1:$HOST_PORT/metrics" | awk -v name="$1" '$1 == name { print $2 }'; }
qmp() { tools/qmp.py "127.0.0.1:$QMP" "$@" >/dev/null; }
console() { # console ПОРТ КОМАНДА…
    local port=$1
    shift
    timeout 60 ssh -F /dev/null -p "$port" -i "$work/ssh/client" -o IdentitiesOnly=yes -o BatchMode=yes \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=20 wsos@127.0.0.1 "$@"
}
clean() { # в публичном сегменте — ни кадра к частным адресам
    grep -q ^guest "$work/seen" || fail "стенд не видит кадров гостя"
    grep -q ^LEAK "$work/seen" && fail "$1: в публичной сети кадр с частным адресом: $(grep -m1 ^LEAK "$work/seen")"
    return 0
}
refused() { # refused ЧТО: оба семейства — ENETUNREACH сразу, сайт отвечает
    local host r
    for host in 10.7.0.1 fd00:7::1 10.7.9.9; do
        r=$(ask "code?host=$host")
        [[ $r =~ ^ENETUNREACH\ (.*\ )?[0-9]{1,3}$|^ENETUNREACH\ (.*\ )?1[0-9]{3}$ ]] || fail "$1: соединение с $host: $r"
    done
    ask "" | grep -q private-net || fail "$1: сайт не отвечает"
}

private=(-netdev "user,id=n1,net=10.7.0.0/24,host=10.7.0.1,dhcpstart=10.7.0.50,ipv6-prefix=fd00:7::,ipv6-prefixlen=64,ipv6-host=fd00:7::1,hostfwd=tcp:127.0.0.1:$SSH_PRIVATE-10.7.0.15:22"
    -device virtio-net-pci,netdev=n1,id=nic1,mac=52:54:00:07:00:02)
boot "${private[@]}"
log_has "net: network private: mac 52-54-00-07-00-02, link up" || fail "адаптер: $(grep -a 'net: ' "$log" | tail -12)"
r=$(ask "ask?host=10.7.0.1")
[[ $r == "ok db from 10.7.0.15 "* ]] || fail "база по IPv4: $r"
r=$(ask "ask?host=fd00:7::1")
[[ $r == "ok db from fd00:7::15 "* ]] || fail "база по IPv6: $r"
r=$(ask "ask?host=10.7.0.1&port=$((DB + 1))")
[[ $r == "error EACCES "* ]] || fail "порт не из правил: $r"
grep -aq "slaac: ipv6 fd00:7" "$log" && fail "адрес из объявления в частной сети"
echo "ok   private-net: база по IPv4 и IPv6 с частных адресов, другой порт — EACCES"

console "$SSH_PUBLIC" net >/dev/null 2>&1 && fail "консоль доступна из публичной сети"
out=$(console "$SSH_PRIVATE" net) || fail "консоль из частной сети: $out"
grep -q "^network  private, 10.7.0.15/32, fd00:7::15/64, 10.7.0.0/16 via 10.7.0.1, adapter 52-54-00-07-00-02, link up" <<<"$out" || fail "net: $out"
echo "ok   private-net: консоль — только через частный адаптер"

before=$(metric rx_martian)
kill -USR1 "$peer"
sleep 3
grep -q "^arp 10.0.2.77" "$work/seen" || fail "на настоящий SYN нет ответа"
(($(metric rx_martian) >= before + 3)) || fail "подделанные кадры не отброшены: $before → $(metric rx_martian)"
clean "подделанные SYN"
echo "ok   private-net: частный адрес отправителя или получателя в публичном сегменте — без ответа"

[[ $(ask "hold?host=10.7.0.1") == ok && $(ask "hold?host=fd00:7::1") == ok ]] || fail "долгие соединения"
qmp set_link '{"name": "nic1", "up": false}'
for ((i = 0; i < 20; i++)); do
    ask "" | grep -q private-net || fail "сайт не отвечает без частной сети"
    sleep 0.5
done
r=$(ask held)
[[ $r != *open* ]] || fail "соединения без линка не закрыты: $r"
refused "линк пропал"
# Строка идёт до последовательного порта не сразу.
for ((i = 0; i < 40; i++)); do
    out=$(grep -a "net: .*network private" "$log" | tail -4)
    ! grep -q "ENETUNREACH" <<<"$out" || break
    sleep 0.5
done
grep -q "link down" <<<"$out" && grep -q "2 connections closed" <<<"$out" && grep -q "ENETUNREACH" <<<"$out" || fail "лог: $out"
[[ $(metric net_links_down) == 1 ]] || fail "net_links_down: $(metric net_links_down)"
clean "линк пропал"
echo "ok   private-net: линк пропал посреди запросов — сайт отвечает, соединения закрыты ($r), новые — ENETUNREACH"

qmp set_link '{"name": "nic1", "up": true}'
for ((i = 0; i < 20; i++)); do
    r=$(ask "ask?host=10.7.0.1")
    [[ $r == "ok db"* ]] && break
    sleep 0.5
done
[[ $r == "ok db"* && $(ask "ask?host=fd00:7::1") == "ok db"* ]] || fail "линк вернулся: $r"
echo "ok   private-net: линк вернулся — база снова доступна"
halt

boot
log_has "network private: no network card for it" || fail "нет строки об адаптере"
refused "без адаптера"
clean "без адаптера"
grep -aq "EXCEPTION\|panic" "$log" && fail "ошибка в логе ядра"
echo "ok   private-net: без адаптера — ENETUNREACH; в публичный сегмент не ушло ни одного кадра к частным адресам"
