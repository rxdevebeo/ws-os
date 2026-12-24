#!/usr/bin/env bash
# Медленные заголовки с нескольких адресов на сервер ядра в QEMU без NAT
# (FAILURES С6, tools/netlab.py slowloris): медленные соединения закрыты
# не позже срока заголовков, честные клиенты обслужены во время атаки.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/log.sh
# Метрики стенд читает по HTTP: при PROFILE=release маршрута сам по себе нет.
export WSOS_TEST_ROUTES=1
LAB_PORT=${LAB_PORT:-$((${HOST_PORT:-19090} + 60))}
QEMU_PORT=${QEMU_PORT:-$((LAB_PORT + 1))}
export NETDEV="dgram,id=n0,local.type=inet,local.host=127.0.0.1,local.port=$QEMU_PORT,remote.type=inet,remote.host=127.0.0.1,remote.port=$LAB_PORT"
log=out/test-slowloris.log
img=out/test-slowloris.img
env=(FIRMWARE=bios MACHINE=hetzner RAMDISK=out/content.img WSOS_TRUST_GATEWAY=0)
[[ -e out/content.img ]] || tools/content.sh >/dev/null
env "${env[@]}" OUT=$img tools/build.sh >/dev/null || { echo "FAIL slowloris: сборка образа"; exit 1; }
: >"$log" # не принять прошлый лог за нынешний
env "${env[@]}" IMG=$img tools/qemu.sh </dev/null >"$log" 2>&1 &
qemu=$!
trap 'kill $qemu 2>/dev/null || true' EXIT
status=0
python3 -I tools/netlab.py slowloris hetzner "$LAB_PORT" "$QEMU_PORT" || { echo "     лог: $log"; status=1; }
if ! log_lacks "EXCEPTION\|panic"; then echo "FAIL slowloris: ошибка в логе ядра: $log"; status=1; fi
exit $status
