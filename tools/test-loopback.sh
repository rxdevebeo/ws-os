#!/usr/bin/env bash
# Программа грузит соседей изнутри машины (manifests/loopback.toml), QEMU:
#   - запросы hog к app через входную точку — под общим лимитом на её имя
#     (20 запросов/с, всплеск 40), calm со своим лимитом отказов не видит;
#   - под потоком UDP от hog базе кадры TCP не отбрасываются (tx_dropped) и
#     обмен с базой по TCP идёт. Сама доля UDP в очереди петли — тест хоста
#     web/tests/loopq.rs: в QEMU очередь до неё не растёт.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip loopback: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
source tools/env.sh
source tools/qemu-server.sh
export ROOTFS=$rootfs MANIFEST=manifests/loopback.toml MEMORY=3G CPU=max SMP=2 TIMEOUT=400 APP_PORT=3000 TLS_PORT=3100
start_server loopback
trap 'kill $qemu 2>/dev/null; wait $qemu 2>/dev/null || true' EXIT
hog=http://127.0.0.1:$((HOST_PORT + 3))
wait_log() {
    for ((i = 0; i < $2; i++)); do
        grep -aq "$1" "$log" && return 0
        sleep 1
    done
    fail "нет «$1»: $(tail -4 "$log")"
}
wait_log "hog: ready" 180
wait_log "base: ready" 60
wait_log "calm: [1-9][0-9]* ok" 60

read -r ok limited other ms < <(curl --silent --fail --max-time 120 "$hog/http?n=400") || fail "/http"
((ok <= 40 + 20 * (ms / 1000 + 1) && limited >= 400 - ok - 8 && other == 0)) ||
    fail "hog через входную точку: $ok ответов, $limited отказов, $other прочих за $ms мс"
sleep 6
calm=$(grep -ao "calm: [0-9]* ok, [0-9]* refused" "$log" | tail -1)
[[ $calm == *" 0 refused" ]] || fail "соседка под лимитом hog: $calm"
echo "ok   hog через входную точку: $ok ответов, $limited отказов за $ms мс; $calm"

before=$(metric loop_udp_dropped) tcp=$(metric tx_dropped)
curl --silent --fail --max-time 60 "$hog/udp?s=10" >"$log.udp" &
flood=$!
sleep 2
for i in 1 2 3; do
    echo=$(curl --silent --fail --max-time 20 "$hog/echo") || fail "обмен с базой под UDP: $echo"
done
wait $flood || fail "/udp"
after=$(metric loop_udp_dropped)
[[ $(metric tx_dropped) == "$tcp" ]] || fail "отброшены кадры не UDP: $tcp → $(metric tx_dropped)"
echo "ok   UDP: отправлено $(cat "$log.udp"), сверх четверти очереди $((after - before)); обмен с базой: $echo мс"
grep -q "EXCEPTION\|panicked" "$log" && fail "ошибка в логе ядра"
true
