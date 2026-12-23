#!/usr/bin/env bash
# Места терминатора TLS в QEMU без NAT (tools/netlab.py tlsseats): 160 адресов
# держат по соединению keep-alive с редкими запросами и занимают всю таблицу
# (MAX_CONNS). Новые клиенты получают ответ, начатый запрос и поток событий не
# рвутся.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip tls-seats: нет $BUN"; exit 0; }
tls_bin=$(tools/tls-rs.sh) || { echo "skip tls-seats: терминатор не собрался (зависимости не в кэше cargo?)"; exit 0; }
rootfs=$(BUN=$BUN TLS_BIN=$tls_bin ROOTFS=${WSOS_TARGET_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/target}/rootfs-tls tools/bun-rootfs.sh)
LAB_PORT=${LAB_PORT:-19170}
QEMU_PORT=${QEMU_PORT:-19171}
export NETDEV="dgram,id=n0,local.type=inet,local.host=127.0.0.1,local.port=$QEMU_PORT,remote.type=inet,remote.host=127.0.0.1,remote.port=$LAB_PORT"
secrets=out/test-tls-seats-secrets
rm -rf "$secrets"
mkdir -p "$secrets/tls"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=wsos.test \
    -addext subjectAltName=DNS:wsos.test -keyout "$secrets/tls/key.pem" -out "$secrets/tls/cert.pem" 2>/dev/null
log=out/test-tls-seats.log
img=out/test-tls-seats.img
trap 'rm -rf "$secrets"' EXIT
env=(FIRMWARE=bios MACHINE=hetzner WSOS_TRUST_GATEWAY=0 WSOS_TEST_ROUTES=1 MEMORY=4G CPU=max)
env "${env[@]}" SECRETS="$secrets" ROOTFS="$rootfs" MANIFEST=manifests/tls-seats.toml OUT=$img tools/build.sh >/dev/null ||
    { echo "FAIL tls-seats: сборка образа"; exit 1; }
env "${env[@]}" IMG=$img tools/qemu.sh </dev/null >"$log" 2>&1 &
qemu=$!
trap 'kill $qemu 2>/dev/null || true; rm -rf "$secrets"' EXIT
status=0
python3 -I tools/netlab.py tlsseats hetzner "$LAB_PORT" "$QEMU_PORT" || { echo "     лог: $log"; status=1; }
grep -a -o "tls stats: .*" "$log" | tail -1 | tr -d '\r' | sed 's/^/     /' || true
if grep -q "EXCEPTION\|panic" "$log"; then echo "FAIL tls-seats: ошибка в логе ядра: $log"; status=1; fi
exit $status
