#!/usr/bin/env bash
# Статическая сеть из манифеста в QEMU: ядро не спрашивает DHCP, берёт адрес,
# шлюз и DNS из манифеста и отвечает по сети. Три прогона: адрес /24
# (manifests/net-static.toml), /32 со шлюзом вне подсети
# (manifests/net-static-p2p.toml) и /32 из секрета net/ipv4 при манифесте
# с /24 — секрет важнее.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
source tools/qemu-server.sh
export TIMEOUT=120
trap 'kill ${qemu:-} 2>/dev/null; wait ${qemu:-} 2>/dev/null || true' EXIT

check() {
    local name=$1 manifest=$2 prefix=$3
    MANIFEST=$manifest start_server "$name"
    [[ -z ${SECRETS:-} ]] || grep -aq "net: address from secret net/ipv4" "$log" || fail "адрес не из секрета"
    grep -aq "net: manifest: ip 10.0.2.15/$prefix, gateway 10.0.2.2" "$log" || fail "адрес не из манифеста: $(grep -a 'net:' "$log" | tail -3)"
    grep -aq "net: manifest: dns \[10.0.2.3\]" "$log" || fail "DNS не из манифеста"
    grep -aq "dhcp" "$log" && fail "ядро спрашивало DHCP: $(grep -a dhcp "$log" | head -2)"
    curl --silent --fail --max-time 10 "$url/healthz" >/dev/null || fail "/healthz по статическому адресу"
    kill "$qemu" 2>/dev/null; wait "$qemu" 2>/dev/null || true
}

check net-static manifests/net-static.toml 24
echo "ok   статическая сеть из манифеста: адрес /24, шлюз и DNS без DHCP, сервер отвечает"
check net-static-p2p manifests/net-static-p2p.toml 32
echo "ok   статическая сеть /32: шлюз вне подсети, сервер отвечает"
secrets=$(mktemp -d)
mkdir -p "$secrets/net"
printf 'ipv4_address = "10.0.2.15/32"\nipv4_gateway = "10.0.2.2"\ndns = ["10.0.2.3"]\ndhcp = false\n' >"$secrets/net/ipv4"
SECRETS=$secrets check net-static-secret manifests/net-static.toml 32
rm -rf "$secrets"
echo "ok   статическая сеть из секрета net/ipv4: важнее манифеста"
