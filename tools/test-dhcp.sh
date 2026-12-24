#!/usr/bin/env bash
# DHCP медленнее запаса ядра и смена адреса в QEMU без NAT (FAILURES С10,
# tools/netlab.py dhcp): ответы через 9 с — гость берёт запасной адрес, затем
# аренду; NAK на продление и новый адрес — сервер ядра отвечает на новом,
# на старом молчит.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/log.sh
# Отвечает встроенный сервер на 8080: в рабочей сборке его нет.
export WSOS_BUILTIN_HTTP=1
LAB_PORT=${LAB_PORT:-$((${HOST_PORT:-19080} + 60))}
QEMU_PORT=${QEMU_PORT:-$((LAB_PORT + 1))}
export NETDEV="dgram,id=n0,local.type=inet,local.host=127.0.0.1,local.port=$QEMU_PORT,remote.type=inet,remote.host=127.0.0.1,remote.port=$LAB_PORT"
log=out/test-dhcp.log
img=out/test-dhcp.img
env=(FIRMWARE=bios MACHINE=hetzner RAMDISK=out/content.img WSOS_TRUST_GATEWAY=0)
[[ -e out/content.img ]] || tools/content.sh >/dev/null
env "${env[@]}" OUT=$img tools/build.sh >/dev/null || { echo "FAIL dhcp: сборка образа"; exit 1; }
: >"$log" # не принять прошлый лог за нынешний
env "${env[@]}" IMG=$img tools/qemu.sh </dev/null >"$log" 2>&1 &
qemu=$!
trap 'kill $qemu 2>/dev/null || true' EXIT
status=0
python3 -I tools/netlab.py dhcp hetzner "$LAB_PORT" "$QEMU_PORT" || { echo "     лог: $log"; status=1; }
log_has "dhcp: no answer in 5000 ms, using static address" || { echo "FAIL dhcp: нет запасного адреса в логе: $log"; status=1; }
log_has "dhcp: ip 203.0.113.20/32, gateway 172.31.1.1" || { echo "FAIL dhcp: в логе нет нового адреса: $log"; status=1; }
if grep -q "EXCEPTION\|panic" "$log"; then echo "FAIL dhcp: ошибка в логе ядра: $log"; status=1; fi
exit $status
