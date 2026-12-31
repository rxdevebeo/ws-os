#!/usr/bin/env bash
# Программа грузит соседей изнутри машины (manifests/loopback.toml), QEMU:
#   - запросы hog к app через входную точку — под общим лимитом на её имя
#     (20 запросов/с, всплеск 40), calm со своим лимитом отказов не видит;
#   - под потоком UDP от hog базе кадры TCP не отбрасываются (tx_dropped) и
#     обмен с базой по TCP идёт. Сама доля UDP в очереди петли — тест хоста
#     web/tests/loopq.rs: в QEMU очередь до неё не растёт;
#   - база узнаёт у ядра имя программы на другом конце (/sys/wsos/peer);
#   - hog держит с базой молчащих соединений больше, чем той хватит кучи,
#     потом открывает и закрывает их без остановки — calm всё это время
#     открывает новые соединения с базой, и ни одно не теряется;
#   - то же с портом терминатора TLS (front): его не лишаются ни calm, ни
#     клиенты снаружи;
#   - поток UDP не держит базу в чтении: calm под ним не ждёт секундами;
#   - calm ждёт базу по `after`, хотя один порт её `listen` — UDP.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip loopback: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
source tools/env.sh
source tools/qemu-server.sh
# Терминатор ждёт сертификат; front его не читает.
secrets=out/test-loopback-secrets
rm -rf "$secrets"
mkdir -p "$secrets/tls"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=wsos.test \
    -addext subjectAltName=DNS:wsos.test -keyout "$secrets/tls/key.pem" -out "$secrets/tls/cert.pem" 2>/dev/null
export SECRETS=$secrets ROOTFS=$rootfs MANIFEST=manifests/loopback.toml MEMORY=3G CPU=max SMP=2 TIMEOUT=400 APP_PORT=3000 TLS_PORT=3100
start_server loopback
trap 'rm -rf "$secrets"; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
front=$((HOST_PORT + 6))
qmp human-monitor-command "{\"command-line\": \"hostfwd_add n0 tcp:127.0.0.1:$front-10.0.2.15:8443\"}" >/dev/null ||
    fail "hostfwd_add"
# Обмен с front снаружи: 100 байт туда и обратно по новому соединению.
outside() {
    python3 -I - "$front" <<'EOF' || fail "front снаружи, пока hog $1"
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=20)
s.sendall(b"x" * 100)
got = 0
while got < 100:
    part = s.recv(100)
    if not part:
        sys.exit(1)
    got += len(part)
EOF
}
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
wait_log "calm: waiting for .*base" 5
wait_log "calm: [1-9][0-9]* ok" 60

# Частями: на занятой машине все 400 не укладываются в срок ответа (30 с).
ok=0 limited=0 other=0 ms=0
for i in 1 2 3 4; do
    read -r a b c d < <(curl --silent --fail --max-time 120 "$hog/http?n=100") || fail "/http"
    ok=$((ok + a)) limited=$((limited + b)) other=$((other + c)) ms=$((ms + d))
done
((ok <= 40 + 20 * (ms / 1000 + 1) && limited >= 400 - ok - 8 && other == 0)) ||
    fail "hog через входную точку: $ok ответов, $limited отказов, $other прочих за $ms мс"
sleep 6
calm=$(grep -ao "calm: [0-9]* ok, [0-9]* refused" "$log" | tail -1)
[[ $calm == *" 0 refused" ]] || fail "соседка под лимитом hog: $calm"
echo "ok   hog через входную точку: $ok ответов, $limited отказов за $ms мс; $calm"

base_line() { grep -ao "calm: base [0-9]* ok, [0-9]* failed, worst [0-9]* ms" "$log" | tail -1; }
calm=$(base_line)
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
sleep 5
worst=$(grep -ao "calm: base .* worst [0-9]* ms" "$log" | grep -A9 -F "$calm" | grep -o "[0-9]* ms" | sort -n | tail -1)
now=$(base_line)
[[ $(cut -d' ' -f5 <<<"$now") == "$(cut -d' ' -f5 <<<"$calm")" ]] && ((${worst% ms} < 3000)) ||
    fail "calm под потоком UDP: было «$calm», стало «$now», дольше всего $worst"
echo "ok   calm под потоком UDP: неудач нет, дольше всего $worst"

who=$(curl --silent --fail --max-time 60 "$hog/who") || fail "/who"
[[ $who == "hog ENOENT, hog ENOENT" ]] || fail "имя hog у базы: $who"
wait_log "calm: named calm ENOENT, calm ENOENT" 5
echo "ok   база знает соседей по имени: IPv4 и IPv6, чужой порт — ENOENT"

turn=0
for i in 1 2 3 4; do
    ms=$(curl --silent --fail --max-time 120 "$hog/turn?n=50") || fail "/turn"
    turn=$((turn + ms))
done
echo "     новое соединение и обмен с базой 200 раз: $turn мс"
unharmed() { # что делает hog, строка calm до того
    local now ok failed was_ok was_failed
    now=$(base_line)
    read -r _ _ was_ok _ was_failed _ <<<"$2"
    read -r _ _ ok _ failed _ <<<"$now"
    ((failed == was_failed && ok >= was_ok + 8)) || fail "calm, пока hog $1: было «$2», стало «$now»"
    echo "ok   hog $1; calm: обменов $((ok - was_ok)), неудач 0, ${now##*, }"
}
before=$(base_line)
curl --silent --fail --max-time 20 "$hog/hold?n=200" >/dev/null || fail "/hold"
sleep 25
open=$(curl --silent --fail --max-time 20 "$hog/free") || fail "/free"
((open >= 20)) || fail "hog удержал только $open соединений"
unharmed "держал $open молчащих соединений" "$before"
# И по внешнему адресу машины: терминатор слушает на всех.
for host in 127.0.0.1 10.0.2.15; do
    before=$(base_line)
    # Без ускорения процессора hog отвечает здесь 11–15 с.
    held=$(curl --silent --show-error --output /dev/null --write-out "%{http_code}" --max-time 60 "$hog/hold?n=200&port=8443&host=$host" 2>&1) &&
        [[ $held == 200 ]] || fail "/hold front $host: $held"
    for i in 1 2 3 4 5; do
        sleep 3
        outside "держит молчащие соединения с $host"
    done
    open=$(curl --silent --fail --max-time 20 "$hog/free") || fail "/free"
    ((open >= 4 && open < 100)) || fail "hog удержал с front $host $open соединений"
    unharmed "держал $open молчащих соединений с front $host (клиент снаружи: 5 обменов)" "$before"
done
before=$(base_line)
opened=$(curl --silent --fail --max-time 60 "$hog/churn?s=20") || fail "/churn"
sleep 5
((opened >= 100)) || fail "hog открыл только $opened соединений"
unharmed "открыл и закрыл $opened соединений за 20 с" "$before"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
true
