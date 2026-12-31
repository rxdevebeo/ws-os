#!/usr/bin/env bash
# Keep-alive исходящих соединений программ (RESILIENCE Т1) в QEMU без NAT
# (tools/netlab.py keepalive): Bun (userland/js/keepalive.js) подключается
# к собеседнику стенда 198.51.100.200:5432.
#   - setKeepAlive(true, 2000): пробы после 2 с простоя; собеседник пропал
#     без FIN — соединение закрывается за срок keep-alive, а не висит;
#   - без настроек: проба после 60 с простоя (по умолчанию у исходящих не к
#     этой машине), собеседник отвечает — соединение живо.
#   - собеседник отвечает, но не подтверждает данные: соединение рвётся за
#     срок ядра (config::TCP_UNACKED_S, здесь 15 с), а не висит.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/log.sh
# Метрики стенд читает по HTTP: при PROFILE=release маршрута сам по себе нет.
export WSOS_TEST_ROUTES=1
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip keepalive: нет $BUN"; exit 0; }
LAB_PORT=${LAB_PORT:-$((${HOST_PORT:-19060} + 60))}
QEMU_PORT=${QEMU_PORT:-$((LAB_PORT + 1))}
export NETDEV="dgram,id=n0,local.type=inet,local.host=127.0.0.1,local.port=$QEMU_PORT,remote.type=inet,remote.host=127.0.0.1,remote.port=$LAB_PORT"
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
log=out/test-keepalive.log
img=out/test-keepalive.img
env=(FIRMWARE=bios MACHINE=hetzner RAMDISK=out/content.img WSOS_TRUST_GATEWAY=0 MEMORY=2G CPU=max WSOS_TCP_UNACKED_S=15)
tools/content.sh >/dev/null
env "${env[@]}" ROOTFS="$rootfs" MANIFEST=manifests/keepalive.toml OUT=$img tools/build.sh >/dev/null ||
    { echo "FAIL keepalive: сборка образа"; exit 1; }
: >"$log" # не принять прошлый лог за нынешний
env "${env[@]}" IMG=$img tools/qemu.sh </dev/null >"$log" 2>&1 &
qemu=$!
trap 'kill $qemu 2>/dev/null || true' EXIT
status=0
python3 -I tools/netlab.py keepalive hetzner "$LAB_PORT" "$QEMU_PORT" || { echo "     лог: $log"; status=1; }
if ! log_lacks "EXCEPTION\|panic"; then echo "FAIL keepalive: ошибка в логе ядра: $log"; status=1; fi
exit $status
