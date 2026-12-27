#!/usr/bin/env bash
# Места на общем порту в QEMU без NAT (tools/netlab.py sharedport,
# manifests/shared-port.toml): два сайта за разными именами делят порт 80.
#   - медленного сайта ждут сто посетителей с двадцати адресов, получившие отказ
#     приходят снова: соседний сайт отвечает на всё и быстро;
#   - туннели WebSocket медленного сайта заняли всё, что им дают, по одному с
#     адреса: соседний сайт свой туннель получает.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/log.sh
export WSOS_TEST_ROUTES=1
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip shared-port: нет $BUN"; exit 0; }
LAB_PORT=${LAB_PORT:-$((${HOST_PORT:-19250} + 60))}
QEMU_PORT=${QEMU_PORT:-$((LAB_PORT + 1))}
export NETDEV="dgram,id=n0,local.type=inet,local.host=127.0.0.1,local.port=$QEMU_PORT,remote.type=inet,remote.host=127.0.0.1,remote.port=$LAB_PORT"
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
log=out/test-shared-port.log
img=out/test-shared-port.img
# 64 места и очередь 32 — наименьший пул: занять его хватает ста посетителей.
env=(FIRMWARE=bios MACHINE=hetzner RAMDISK=out/content.img WSOS_TRUST_GATEWAY=0 MEMORY=2G CPU=max
    WSOS_GATEWAY_CONNS=64 MANIFEST=manifests/shared-port.toml)
tools/content.sh >/dev/null
env "${env[@]}" ROOTFS="$rootfs" OUT=$img tools/build.sh >/dev/null ||
    { echo "FAIL shared-port: сборка образа"; exit 1; }
: >"$log" # не принять прошлый лог за нынешний
env "${env[@]}" IMG=$img tools/qemu.sh </dev/null >"$log" 2>&1 &
qemu=$!
trap 'kill $qemu 2>/dev/null || true' EXIT
status=0
python3 -I tools/netlab.py sharedport hetzner "$LAB_PORT" "$QEMU_PORT" || { echo "     лог: $log"; status=1; }
if ! log_lacks "EXCEPTION\|panic"; then echo "FAIL shared-port: ошибка в логе ядра: $log"; status=1; fi
exit $status
