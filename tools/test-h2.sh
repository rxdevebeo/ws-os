#!/usr/bin/env bash
# HTTP/2 на краю (этап 13) в QEMU: терминатор wsos-tls с ALPN h2 перед
# приложением (userland/js/load.js); ядро видит только HTTP/1.1:
#   - curl --http2: ALPN h2, адрес клиента из PROXY (X-Forwarded-For),
#     тело 1 МиБ туда и обратно, 30 запросов одним соединением;
#   - HTTP/1.1 по тому же порту — как раньше;
#   - поток событий (text/event-stream): каждое событие доходит сразу, до
#     конца ответа, и рядом в том же соединении идут запросы;
#   - сырые кадры (tools/h2-probe.py): отказы потоков на запрещённые
#     заголовки и расхождение content-length с DATA (контрабанда при
#     понижении версии), Expect: 100-continue — 100 до тела, отмена потока
#     клиентом — отмена запроса в программе (сброс TCP во входную точку),
#     49-й поток — REFUSED_STREAM, rapid reset, поток CONTINUATION, поток
#     PING — GOAWAY, окно, закрытое молчащим клиентом, — RST_STREAM за 30 с;
#   - пул терминатора: 12 запросов подряд одним соединением — ответы на свои
#     запросы, во входную точку — одним соединением (gw_h2_streams минус
#     gw_h2_conns — не меньше 11); счётчики терминатора.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip h2: нет $BUN"; exit 0; }
tls_bin=$(tools/tls-rs.sh) || { (($? == 3)) || { echo "FAIL h2: userland/tls-rs не собирается"; exit 1; }; echo "skip h2: зависимости tls-rs не в кэше cargo"; exit 0; }
grep -q HTTP2 <<<"$(curl -V)" || { echo "skip h2: curl без HTTP/2"; exit 0; }
rootfs=$(BUN=$BUN TLS_BIN=$tls_bin ROOTFS=${WSOS_TARGET_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/target}/rootfs-tls tools/bun-rootfs.sh)
source tools/qemu-server.sh
# Без KVM (TCG) машина в разы медленнее: сроки ожидания длиннее.
slow=1
[[ ${WSOS_QEMU_ACCEL:-auto} != tcg && -w /dev/kvm ]] || slow=8

secrets=out/test-h2-secrets
keys=out/test-h2-ssh
rm -rf "$secrets" "$keys"
mkdir -p "$secrets/tls" "$keys"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=wsos.test \
    -addext subjectAltName=DNS:wsos.test -keyout "$secrets/tls/key.pem" -out "$secrets/tls/cert.pem" 2>/dev/null
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
trap 'rm -rf "$secrets" "$keys"; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT

export ROOTFS=$rootfs SECRETS=$secrets MEMORY=2G CPU=max TIMEOUT=$((300 * slow)) APP_PORT=3000 TLS_PORT=443
WSOS_INIT="/bin/bun /app/load.js" WSOS_TLS_INIT=/bin/wsos-tls start_server h2
tls_port=$((HOST_PORT + 3))
https=(curl --silent --show-error --fail --max-time $((20 * slow)) --cacert "$secrets/tls/cert.pem"
    --resolve "wsos.test:$tls_port:127.0.0.1")
base=https://wsos.test:$tls_port
for ((i = 0; i < 120 * slow; i++)); do
    "${https[@]}" "$base/" >/dev/null 2>&1 && break
    sleep 1
done
console() {
    timeout $((60 * slow)) ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
json() { python3 -c "import json,sys; print(json.load(sys.stdin).get('$1', ''))"; }

# curl: HTTP/2 через ALPN, адрес клиента из PROXY.
out=$("${https[@]}" --http2 -w '\n%{http_version}' "$base/headers") || fail "HTTPS h2: /headers"
[[ $(tail -1 <<<"$out") == 2 ]] || fail "не HTTP/2: $(tail -1 <<<"$out")"
xff=$(head -n -1 <<<"$out" | json x-forwarded-for)
[[ $xff == 10.0.2.2 ]] || fail "X-Forwarded-For «$xff» вместо 10.0.2.2"
echo "ok   ALPN h2: HTTP/2 до терминатора, HTTP/1.1 до программы; X-Forwarded-For $xff"

head -c 1048576 /dev/urandom >out/test-h2.body
want=$(sha256sum out/test-h2.body | cut -d' ' -f1)
got=$("${https[@]}" --http2 --data-binary @out/test-h2.body -H "Content-Type: application/octet-stream" "$base/echo")
rm -f out/test-h2.body
[[ $got == "1048576 $want" ]] || fail "тело 1 МиБ по HTTP/2: «$got»"
got=$("${https[@]}" --http2 -T - -X POST "$base/echo" < <(printf 'no-length-body'))
[[ $got == "14 $(printf 'no-length-body' | sha256sum | cut -d' ' -f1)" ]] || fail "тело без длины (chunked к программе): «$got»"
echo "ok   тело 1 МиБ по HTTP/2 и тело без длины — SHA-256 совпадает"

urls=()
for i in $(seq 30); do urls+=("$base/asset/64?i=$i" -o /dev/null); done
res=$("${https[@]}" --http2 --parallel --parallel-max 30 -w '%{http_code} %{http_version} %{num_connects}\n' "${urls[@]}")
[[ $(grep -c "^200 2 " <<<"$res") == 30 ]] || fail "30 запросов по HTTP/2: $res"
[[ $(awk '{s += $3} END {print s}' <<<"$res") == 1 ]] || fail "запросы шли не одним соединением: $res"
echo "ok   30 запросов параллельно одним соединением HTTP/2 — все 200"

v=$("${https[@]}" --http1.1 -o /dev/null -w '%{http_version}' "$base/")
[[ $v == 1.1 ]] || fail "HTTP/1.1 по порту 443: $v"
echo "ok   HTTP/1.1 по тому же порту — как раньше"

# Поток событий: шесть с паузой 2 с и рядом 20 запросов тем же соединением.
urls=()
for i in $(seq 20); do urls+=("$base/asset/64?s=$i" -o /dev/null); done
"${https[@]}" --http2 --no-buffer --parallel --parallel-max 50 -w '%{stderr}%{num_connects} %{http_version} %{http_code}\n' \
    "$base/sse?gap=2&n=6" -o - "${urls[@]}" 2>out/test-h2.sse | python3 -I -c '
import os, sys, time
t0, seen, data = time.monotonic(), [], b""
while part := os.read(0, 65536):
    data += part
    while len(seen) < data.count(b"data: event "):
        seen.append(time.monotonic() - t0)
gaps = [b - a for a, b in zip(seen, seen[1:])]
assert len(seen) == 6 and min(gaps) > 1, f"события пришли не по одному: {seen}"
' || fail "SSE по HTTP/2: $(cat out/test-h2.sse)"
[[ $(grep -c " 2 200$" out/test-h2.sse) == 21 && $(awk '{s += $1} END {print s}' out/test-h2.sse) == 1 ]] ||
    fail "SSE и запросы не в одном соединении HTTP/2: $(sort out/test-h2.sse | uniq -c)"
rm -f out/test-h2.sse
echo "ok   SSE по HTTP/2: события доходят по одному, рядом 20 запросов в том же соединении"

# Сырые кадры.
export WSOS_SNI=wsos.test WSOS_AUTHORITY=wsos.test
probe() { timeout $((120 * slow)) python3 -I tools/h2-probe.py 127.0.0.1 "$tls_port" "$@" || fail "h2-probe $*"; }
probe get malformed length expect reuse
before=$("${https[@]}" "$base/stats" | json aborted)
WSOS_SLOW="/work?ms=30000" probe cancel
for ((i = 0; i < 20 * slow; i++)); do
    after=$("${https[@]}" "$base/stats" | json aborted)
    ((after > before)) && break
    sleep 1
done
((after > before)) || fail "отмена потока не дошла до программы (aborted $before → $after)"
echo "ok   отмена потока HTTP/2 — запрос в программе отменён (aborted $before → $after)"
WSOS_SLOW="/work?ms=$((2000 * slow))" probe refused
probe rapid-reset continuation ping-flood
# Закрытое окно без сетевой активности: срок проверяет обход терминатора.
WSOS_STALL_S=$((60 * slow)) probe stall

metrics=$(console metrics)
h2=$(awk '$1 == "gw_h2_streams" {print $2}' <<<"$metrics")
h2c=$(awk '$1 == "gw_h2_conns" {print $2}' <<<"$metrics")
((h2 > 30)) || fail "gw_h2_streams: «$h2»"
# Пул терминатора: потоки идут во входную точку подряд по keep-alive, строка
# PROXY — одна на соединение. 12 запросов подряд (reuse) — одно соединение,
# 11 потоков без нового; параллельным потокам нужны свои соединения.
((h2c > 0 && h2 - h2c >= 11)) || fail "потоки не переиспользуют соединения с входной точкой: gw_h2_conns $h2c, gw_h2_streams $h2"
"${https[@]}" "$base/" >/dev/null || fail "HTTPS после всех проверок"
# Строка счётчиков — раз в 5 с при изменении; под TCG ядро может терять
# строки лога, поэтому — ожидание новой строки с повтором запроса.
for ((i = 0; i < 6; i++)); do
    sleep 6
    stats=$(grep -a -o "tls stats: .*h2 errors [1-9].*" "$log" | tail -1 | tr -d '\r')
    [[ -n $stats ]] && break
    "${https[@]}" "$base/?again=$i" >/dev/null || true
done
# Отказы уже проверены по кадрам GOAWAY: без строки — только предупреждение.
[[ -n $stats ]] || stats="строки счётчиков с h2 errors в логе нет: $(grep -a -o "tls stats: .*" "$log" | tail -1 | tr -d '\r')"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
echo "ok   h2: gw_h2_streams $h2, gw_h2_conns $h2c; $stats"
