#!/usr/bin/env bash
# Замер сканеров (шаг 0; kernel/src/scans.rs) в QEMU без NAT
# (tools/netlab.py scanners): закрытые порты TCP и UDP и пути чужих систем
# посчитаны, честные запросы — нет, решений по этим признакам нет. Чужой Host —
# в tools/test-domains.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/log.sh
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip scanners: нет $BUN"; exit 0; }
LAB_PORT=${LAB_PORT:-$((${HOST_PORT:-19080} + 60))}
QEMU_PORT=${QEMU_PORT:-$((LAB_PORT + 1))}
export NETDEV="dgram,id=n0,local.type=inet,local.host=127.0.0.1,local.port=$QEMU_PORT,remote.type=inet,remote.host=127.0.0.1,remote.port=$LAB_PORT"
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
log=out/test-scanners.log
img=out/test-scanners.img
env=(FIRMWARE=bios MACHINE=hetzner RAMDISK=out/content.img WSOS_TEST_ROUTES=1 WSOS_TRUST_GATEWAY=0 MEMORY=2G CPU=max)
tools/content.sh >/dev/null
env "${env[@]}" ROOTFS="$rootfs" WSOS_INIT="/bin/bun /app/breach.js" OUT=$img tools/build.sh >/dev/null ||
    { echo "FAIL scanners: сборка образа"; exit 1; }
: >"$log" # не принять прошлый лог за нынешний
env "${env[@]}" IMG=$img tools/qemu.sh </dev/null >"$log" 2>&1 &
qemu=$!
trap 'kill $qemu 2>/dev/null || true' EXIT
status=0
python3 -I tools/netlab.py scanners hetzner "$LAB_PORT" "$QEMU_PORT" || { echo "     лог: $log"; status=1; }
if ! log_lacks "EXCEPTION\|panic"; then echo "FAIL scanners: ошибка в логе ядра: $log"; status=1; fi
exit $status
