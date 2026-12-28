#!/usr/bin/env bash
# SYN-флуд с подменой адресов на сервер ядра в QEMU без NAT (FAILURES С5,
# tools/netlab.py synflood): пул забит полуоткрытыми — порт в режиме SYN
# cookies, честные клиенты во время флуда получают ответ, ACK с подобранным
# номером соединения не открывает, клиент с метками времени TCP сохраняет
# масштаб окна и SACK. Второй порт — консоль SSH: флуд на порт
# сервера не держит её порт в режиме cookies.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/log.sh
LAB_PORT=${LAB_PORT:-$((${HOST_PORT:-19070} + 60))}
QEMU_PORT=${QEMU_PORT:-$((LAB_PORT + 1))}
export NETDEV="dgram,id=n0,local.type=inet,local.host=127.0.0.1,local.port=$QEMU_PORT,remote.type=inet,remote.host=127.0.0.1,remote.port=$LAB_PORT"
log=out/test-synflood.log
img=out/test-synflood.img
keys=$(mktemp -d)
qemu=
cleanup() {
    [[ -z $qemu ]] || kill "$qemu" 2>/dev/null || true
    rm -f "${keys:?}"/{host_ed25519,client}{,.pub} "${keys:?}/authorized_keys"
    rmdir "${keys:?}"
}
trap cleanup EXIT
for key in host_ed25519 client; do
    ssh-keygen -q -t ed25519 -N '' -f "$keys/$key"
done
cp "$keys/client.pub" "$keys/authorized_keys"
env=(WSOS_SSH_DIR="$keys" FIRMWARE=bios MACHINE=hetzner RAMDISK=out/content.img WSOS_TRUST_GATEWAY=0 WSOS_TEST_ROUTES=1)
[[ -e out/content.img ]] || tools/content.sh >/dev/null
env "${env[@]}" OUT=$img tools/build.sh >/dev/null || { echo "FAIL synflood: сборка образа"; exit 1; }
: >"$log" # не принять прошлый лог за нынешний
env "${env[@]}" IMG=$img tools/qemu.sh </dev/null >"$log" 2>&1 &
qemu=$!
status=0
python3 -I tools/netlab.py synflood hetzner "$LAB_PORT" "$QEMU_PORT" || { echo "     лог: $log"; status=1; }
log_has "SYN cookies on" || { echo "FAIL synflood: в логе нет «SYN cookies on»: $log"; status=1; }
if ! log_lacks "EXCEPTION\|panic"; then echo "FAIL synflood: ошибка в логе ядра: $log"; status=1; fi
exit $status
