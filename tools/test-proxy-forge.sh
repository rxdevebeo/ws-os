#!/usr/bin/env bash
# Захваченный терминатор TLS в QEMU (tools/tls-forge.js): из
# каждых пяти соединений честное одно, остальные называют чужой адрес, чужой
# порт, UNKNOWN или обходятся без PROXY; по честному, когда клиент ушёл,
# терминатор шлёт ещё один запрос от его имени. Проверяется, что до программы доходят
# только честные, с настоящим адресом клиента, а прочие входная точка
# закрывает и считает (gw_proxy_rejected).
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip proxy-forge: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN ROOTFS=${WSOS_TARGET_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/target}/rootfs-forge tools/bun-rootfs.sh)
source tools/qemu-server.sh
cp tools/tls-forge.js "$rootfs/app/"
secrets=out/test-proxy-forge-secrets
rm -rf "$secrets"
mkdir -p "$secrets/tls"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=wsos.test \
    -addext subjectAltName=DNS:wsos.test -keyout "$secrets/tls/key.pem" -out "$secrets/tls/cert.pem" 2>/dev/null
export ROOTFS=$rootfs SECRETS=$secrets MEMORY=2G CPU=max TIMEOUT=300 APP_PORT=3000 TLS_PORT=443
WSOS_INIT="/bin/bun /app/load.js" WSOS_TLS_INIT="/bin/bun /app/tls-forge.js" start_server proxy-forge
trap 'rm -rf "$secrets"; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
tls_port=$((HOST_PORT + 3))
get() {
    curl --silent --fail --max-time 20 --cacert "$secrets/tls/cert.pem" \
        --resolve "wsos.test:$tls_port:127.0.0.1" "https://wsos.test:$tls_port/headers" 2>/dev/null
}
metric() { curl --silent --max-time 5 "http://127.0.0.1:$HOST_PORT/metrics" | awk '$1 == "gw_proxy_rejected" {print $2}'; }
for ((i = 0; i < 120; i++)); do
    get >/dev/null && break
    sleep 1
done
((i < 120)) || fail "честное соединение не прошло: $(grep -a tls "$log" | tail -3)"
sleep 3 # запрос от имени ушедшего — и после ожидания выше
before=$(metric)
passed=0
for ((i = 0; i < 20; i++)); do
    out=$(get) || continue
    xff=$(python3 -I -c 'import json,sys; print(json.load(sys.stdin).get("x-forwarded-for", ""))' <<<"$out")
    [[ $xff == 10.0.2.2 ]] || fail "до программы дошёл адрес «$xff»"
    passed=$((passed + 1))
done
sleep 3
rejected=$(($(metric) - before))
((passed == 4 && rejected == 20)) || fail "из 20 соединений прошло $passed (ожидалось 4), отклонено $rejected (ожидалось 16 и 4 запроса после ухода клиента)"
echo "ok   proxy-forge: из 20 соединений прошли 4 честных, чужой адрес, чужой порт, UNKNOWN, без PROXY и запросы от имени ушедших закрыты (gw_proxy_rejected +$rejected)"
