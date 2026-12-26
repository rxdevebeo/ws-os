#!/usr/bin/env bash
# IPv6 и несколько адресов на интерфейсе в QEMU. Части:
#   net   стенд tools/netlab.py (manifests/ipv6.toml): адрес из объявления
#         маршрутизатора (SLAAC), статический и link-local, NDP и ping; HTTP по
#         IPv6 и по второму IPv4; белый список порта, заголовки расширений,
#         чужие и поддельные адреса — без ответа; лимиты — на сеть /64;
#         затем узкое звено (netlab.py pmtu): MTU пути по ICMP для IPv4 и IPv6 и
#         без ICMP (чёрная дыра)
#   dhcp6 стенд (manifests/ipv6-dhcp.toml): маршрутизатор отсылает к серверу
#         DHCPv6 — адрес и DNS от него, продление, конец аренды, другой адрес,
#         порченые ответы, отказ от адреса при выключении
#   user  user-сеть QEMU (manifests/ipv6-app.toml): SLAAC от slirp, Bun
#         соединяется с хостом по IPv6 (TCP и UDP), правила outbound
#   app   стенд: Bun слушает `::` за входной точкой, клиенты — по IPv6
# Без Bun части user и app пропускаются.
#   tools/test-ipv6.sh [net|dhcp6|user|app]   по умолчанию все
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
mkdir -p out
source tools/qemu-server.sh
LAB_PORT=${LAB_PORT:-$((${HOST_PORT:-19050} + 60))}
QEMU_PORT=${QEMU_PORT:-$((LAB_PORT + 1))}
lab_net="dgram,id=n0,local.type=inet,local.host=127.0.0.1,local.port=$QEMU_PORT,remote.type=inet,remote.host=127.0.0.1,remote.port=$LAB_PORT"
parts=" ${*:-net dhcp6 user app} "
peer=
trap 'kill ${qemu:-} ${peer:-} 2>/dev/null || true; wait ${qemu:-} ${peer:-} 2>/dev/null || true' EXIT

stop() {
    kill "$qemu" 2>/dev/null || true
    wait "$qemu" 2>/dev/null || true
}
# lab КОМАНДА ОБРАЗ — прогон стенда с готовым образом
lab() {
    test_name=ipv6-$1 log=out/test-ipv6-$1.log
    : >"$log" # не принять прошлый лог за нынешний
    NETDEV=$lab_net IMG=$2 QMP_PORT=$((HOST_PORT + 4)) tools/qemu.sh </dev/null >"$log" 2>&1 &
    qemu=$!
    QMP_PORT=$((HOST_PORT + 4)) python3 -I tools/netlab.py "$1" ipv6 "$LAB_PORT" "$QEMU_PORT" || fail "проверка на стенде"
    log_lacks "EXCEPTION\|panic" || fail "ошибка в логе ядра"
    stop
}
# logged ШАБЛОН ЧТО — строка лога ядра
logged() {
    log_has "$1" || fail "в логе нет «$1»: $(grep -a 'net:' "$log" | tail -8)"
    echo "ok   ipv6: $2"
}

if [[ $parts == *" net "* ]]; then
    MANIFEST=manifests/ipv6.toml WSOS_TEST_ROUTES=1 WSOS_TRUST_GATEWAY=0 OUT=out/test-ipv6.img tools/build.sh >/dev/null ||
        { echo "FAIL ipv6: сборка образа"; exit 1; }
    lab ipv6 out/test-ipv6.img
    logged "net: manifest: ip 10.0.2.15/24, gateway 10.0.2.2" "основной адрес IPv4"
    logged "net: manifest: extra ip 10.0.2.16/32" "дополнительный адрес IPv4"
    logged "net: slaac: ipv6 2001:db8:1:[0-9a-f:]*/64, gateway \[fe80::1\]" "адрес и шлюз из объявления маршрутизатора"
    lab pmtu out/test-ipv6.img
    # MTU уже сверен по MSS и метрикам. На занятой машине порт отстаёт, и ядро
    # пропускает в нём старые строки, о чём и пишет: тогда этой строки не ждать.
    if grep -aq "log: dropped [0-9]* lines" "$log" && ! log_has "net: path MTU 1400 to 10.0.2.201:"; then
        echo "     строка о MTU пути не дошла до порта: $(grep -ac 'log: dropped' "$log") пропусков"
    else
        logged "net: path MTU 1400 to 10.0.2.201:[0-9]* (reported by 192.0.2.254): MSS 1360" "MTU пути IPv4 в логе"
    fi
fi

if [[ $parts == *" dhcp6 "* ]]; then
    MANIFEST=manifests/ipv6-dhcp.toml WSOS_TEST_ROUTES=1 WSOS_TRUST_GATEWAY=0 OUT=out/test-dhcp6.img tools/build.sh >/dev/null ||
        { echo "FAIL dhcp6: сборка образа"; exit 1; }
    lab dhcp6 out/test-dhcp6.img
    logged "net: dhcpv6: dns \[2001:db8:1::53\]" "DNS из ответа DHCPv6"
    logged "net: dhcpv6: ipv6 2001:db8:1::a1 is gone" "конец аренды в логе"
fi

[[ $parts == *" user "* || $parts == *" app "* ]] || exit 0
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip ipv6 user, app: нет $BUN"; exit 0; }
ROOTFS=$(BUN=$BUN ROOTFS=$WSOS_TARGET_DIR/rootfs-ipv6 tools/bun-rootfs.sh)
export ROOTFS MEMORY=3G CPU=max TIMEOUT=300
img=out/test-ipv6-app.img
MANIFEST=manifests/ipv6-app.toml WSOS_TEST_ROUTES=1 OUT=$img tools/build.sh >/dev/null ||
    { echo "FAIL ipv6: сборка образа с Bun"; exit 1; }

if [[ $parts == *" user "* ]]; then
    # Сервер на ::1 хоста: в user-сети QEMU это fec0::2.
    exec {out_fd}< <(exec python3 -I -c '
import socket, threading
t = socket.create_server(("::1", 0), family=socket.AF_INET6)
for port in range(18900, 19000):
    try:
        t = socket.create_server(("::1", port), family=socket.AF_INET6)
        u = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        u.bind(("::1", port))
        break
    except OSError:
        pass
print(port, flush=True)
def udp():
    while True:
        d, a = u.recvfrom(2048)
        u.sendto(b"pong " + d, a)
threading.Thread(target=udp, daemon=True).start()
while True:
    c, _ = t.accept()
    c.sendall(b"host")
    c.close()')
    peer=$!
    read -r -u "$out_fd" peer_port
    APP_PORT=3000 start_server ipv6-user "$img"
    trap 'kill ${qemu:-} ${peer:-} 2>/dev/null || true; wait ${qemu:-} 2>/dev/null || true' EXIT
    app=http://127.0.0.1:$((HOST_PORT + 2))
    for ((i = 0; i < 240; i++)); do
        curl --silent --fail --max-time 5 "$app/whoami" >/dev/null && break
        sleep 1
    done
    ask() { curl --silent --max-time 30 "$app/$1"; }
    logged "net: slaac: ipv6 fec0::[0-9a-f:]*/64, gateway \[fe80::2\]" "SLAAC в user-сети QEMU"
    slaac=$(grep -ao "slaac: ipv6 fec0::[0-9a-f:]*" "$log" | head -1 | cut -d' ' -f3)
    r=$(ask "connect?host=fec0::2&port=$peer_port")
    [[ $r == "IPv6 $slaac>fec0::2 host" ]] || fail "TCP к хосту по IPv6: $r"
    echo "ok   ipv6: программа соединилась с хостом: $r"
    r=$(ask "udp?host=fec0::2&port=$peer_port")
    [[ $r == "IPv6 fec0::2 pong ping" ]] || fail "UDP к хосту по IPv6: $r"
    echo "ok   ipv6: датаграмма и ответ: $r"
    r=$(ask self)
    [[ $r == "ok "* ]] || fail "/self: $r"
    echo "ok   ipv6: свои сокеты: $r"
    # Последним: запрещённое соединение — признак взлома, и адрес, с которого
    # пришёл единственный запрос в работе, закрыт на час.
    r=$(ask "connect?host=2001:db8:99::1&port=80")
    [[ $r == "error EACCES" ]] || fail "outbound не из манифеста: $r"
    echo "ok   ipv6: правила outbound: $r"
    stop
fi
[[ $parts == *" app "* ]] && lab ipv6app "$img"
exit 0
