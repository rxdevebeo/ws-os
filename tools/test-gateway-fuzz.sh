#!/usr/bin/env bash
# Фаззинг автомата входной точки и сервера ядра на :8080 в QEMU
# (tools/gateway-fuzz.py): Bun (userland/js/load.js) за входной точкой, как
# в tools/test-gateway.sh, и запросы по грамматике с порчей, конвейером,
# Upgrade, уходом клиента на любом байте. Ошибка ядра — перезагрузка машины
# (QEMU с -no-reboot завершается), поэтому проверка — ядро живо до конца,
# в логе нет паники и исключения.
#   tools/test-gateway-fuzz.sh [СЕКУНД [ЗЕРНО]]   по умолчанию 120 с, случайное зерно
set -euo pipefail
cd "$(dirname "$0")/.."
secs=${1:-120}
seed=${2:-}
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip gateway-fuzz: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
source tools/qemu-server.sh
export ROOTFS=$rootfs MEMORY=2G CPU=max TIMEOUT=300 WSOS_GATEWAY_CONNS=64
APP_PORT=3000 WSOS_INIT="/bin/bun /app/load.js" start_server gateway-fuzz
app_port=$((HOST_PORT + 2))
for ((i = 0; i < 120; i++)); do
    curl --silent --fail --max-time 5 "http://127.0.0.1:$app_port/" >/dev/null && break
    sleep 1
done
curl --silent --fail --max-time 5 "http://127.0.0.1:$app_port/" >/dev/null || fail "Bun не отвечает за входной точкой"
python3 -I tools/gateway-fuzz.py 127.0.0.1 "$app_port" "$HOST_PORT" "$secs" $seed || fail "фаззер: ядро перестало отвечать"
kill -0 $qemu 2>/dev/null || fail "QEMU завершился (перезагрузка ядра)"
grep -aq "EXCEPTION\|panicked\|panic:" "$log" && fail "паника или исключение в логе ядра"
curl --silent --fail --max-time 10 "$url/healthz" >/dev/null || fail "/healthz в конце"
echo "ok   gateway-fuzz: $secs с, запросов $(metric gw_requests), отказов разбора $(metric gw_rejected), ошибок апстрима $(metric gw_upstream_errors), тела сверх предела $(metric gw_body_too_large)"
