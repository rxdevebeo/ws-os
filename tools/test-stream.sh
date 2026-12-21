#!/usr/bin/env bash
# Автоматическая проверка этапа 3 в QEMU: потоковый ответ и отзывчивость при медленном клиенте.
#   SLOW_LEN    длина медленного скачивания, байт (по умолчанию 16 МиБ)
#   SLOW_RATE   скорость медленного клиента для curl (по умолчанию 512K)
#   MAX_HEALTHZ_MS  порог задержки /healthz (по умолчанию 500)
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/qemu-server.sh
start_server stream

SLOW_LEN=${SLOW_LEN:-$((16 * 1024 * 1024))}
SLOW_RATE=${SLOW_RATE:-512K}
MAX_HEALTHZ_MS=${MAX_HEALTHZ_MS:-500}
tmp=$(mktemp -d)
trap 'kill $qemu 2>/dev/null || true; rm -rf "$tmp"' EXIT

# Ожидаемое содержимое: байт по смещению i равен i % 251 (web/src/stream.rs).
expected_sha() {
    python3 -I -c '
import hashlib, sys
n = int(sys.argv[1]); block = bytes(i % 251 for i in range(251)); h = hashlib.sha256()
h.update(block * (n // 251)); h.update(block[: n % 251]); print(h.hexdigest())' "$1"
}

# 1. Целостность и длина.
len=$((3 * 1024 * 1024 + 123))
curl --silent --show-error --fail --max-time 60 --dump-header "$tmp/headers" \
    --output "$tmp/body" "$url/test/stream/$len" || fail "/test/stream/$len не ответил 200"
grep -qi "^content-length: $len" "$tmp/headers" || fail "неверный Content-Length"
[[ $(stat -c %s "$tmp/body") == "$len" ]] || fail "получено $(stat -c %s "$tmp/body") байт вместо $len"
[[ $(sha256sum <"$tmp/body" | cut -d' ' -f1) == $(expected_sha $len) ]] || fail "SHA-256 не совпадает"
echo "ok   stream: $len байт, SHA-256 совпадает"

code=$(curl --silent --output /dev/null --write-out '%{http_code}' --max-time 5 "$url/test/stream/99999999999")
[[ $code == 400 ]] || fail "слишком длинный поток вернул $code вместо 400"

# 2. Медленный клиент и отзывчивость /healthz.
curl --silent --fail --limit-rate "$SLOW_RATE" --output "$tmp/slow" "$url/test/stream/$SLOW_LEN" &
slow=$!
sleep 3   # даём буферам по пути заполниться
max_ms=0
for ((i = 0; i < 20; i++)); do
    t=$(curl --silent --show-error --fail --max-time 2 --output /dev/null \
        --write-out '%{time_total}' "$url/healthz") || fail "/healthz не ответил во время скачивания"
    ms=$(awk -v t="$t" 'BEGIN { printf "%d", t * 1000 }')
    ((ms > max_ms)) && max_ms=$ms
    sleep 0.2
done
kill -0 $slow 2>/dev/null || fail "медленное скачивание закончилось раньше замера, увеличьте SLOW_LEN"
((max_ms <= MAX_HEALTHZ_MS)) || fail "/healthz отвечал до $max_ms мс (порог $MAX_HEALTHZ_MS)"
echo "ok   healthz во время медленного скачивания: максимум $max_ms мс"

waits=$(metric tx_full_waits)
peak=$(metric tx_queue_peak)
((waits > 0)) || fail "tx_full_waits = 0: обработчик ни разу не ждал места в буфере"
((peak >= 60 * 1024)) || fail "tx_queue_peak = $peak: буфер отправки не заполнялся"
echo "ok   tx_full_waits=$waits tx_queue_peak=$peak"

wait $slow || fail "медленное скачивание завершилось с ошибкой"
[[ $(stat -c %s "$tmp/slow") == "$SLOW_LEN" ]] || fail "медленное скачивание: неполный ответ"
echo "ok   stream: медленное скачивание $SLOW_LEN байт завершено, loop_us_max=$(metric loop_us_max)"

# 3. Рабочая сборка со встроенным сервером (находка 16): /test/stream нет,
# /metrics снаружи — 404 (шлюз QEMU — обычный адрес, как на сервере).
kill $qemu; wait $qemu 2>/dev/null || true
WSOS_TEST_ROUTES=0 WSOS_BUILTIN_HTTP=1 WSOS_TRUST_GATEWAY=0 start_server stream-prod
for path in /test/stream /test/stream/10 /metrics; do
    code=$(curl --silent --output /dev/null --write-out '%{http_code}' --max-time 5 "$url$path")
    [[ $code == 404 ]] || fail "рабочая сборка: $path ответил $code вместо 404"
done
curl --silent --fail --max-time 5 "$url/healthz" >/dev/null || fail "рабочая сборка: /healthz"
echo "ok   рабочая сборка: /test/stream и /metrics снаружи — 404"
