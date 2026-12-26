#!/usr/bin/env bash
# Этап 12: программы на Go из официальных выпусков в QEMU, профиль go
# (manifest/src/profile.rs), manifests/go.toml, два ядра:
#   - Caddy 2.11.9 снаружи, запечатан: статика с gzip, обратный прокси к
#     мониторингу NATS и к публикатору на Bun;
#   - NATS 2.15.3 с JetStream на томе: 500 сообщений с подтверждением,
#     GOMAXPROCS = числу ядер машины;
#   - Litestream 0.5.18 реплицирует базу SQLite публикатора в каталог тома;
#   - сброс машины, вторая загрузка с тем же томом: поток JetStream цел,
#     задание restore (Litestream) восстанавливает базу из реплики.
# Ни одного вызова вне профиля; рантайм Go: потоки clone, вытеснение
# горутин tgkill(SIGURG), список интерфейсов по AF_NETLINK — одна петля.
# Программы — tools/go-rootfs.sh (выпуски с закреплёнными суммами).
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip go: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/go-rootfs.sh)
source tools/qemu-server.sh
data=out/test-go-data.img
rm -f "$data"
mkdir -p out
truncate -s 256M "$data"
slow=1
[[ ${WSOS_QEMU_ACCEL:-auto} != tcg && -w /dev/kvm ]] || slow=4
export ROOTFS=$rootfs MANIFEST=manifests/go.toml MEMORY=2G SMP=2 CPU=max TIMEOUT=$((300 * slow)) APP_PORT=3000 DATA_DISK=$data
app=http://127.0.0.1:$((HOST_PORT + 2))
wait_log() {
    for ((i = 0; i < $2; i++)); do
        grep -aq "$1" "$log" && return 0
        sleep 1
    done
    return 1
}
wait_http() {
    for ((i = 0; i < $2; i++)); do
        curl -sf -o /dev/null --max-time 10 "$app$1" && return 0
        grep -aq "outside profile" "$log" && return 1
        sleep 1
    done
    return 1
}
json() { python3 -I -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
# Ни вызовов вне профиля, ни падений программ, ни ошибок ядра.
clean_log() {
    tr -d '\r' <"$log" | grep -a "outside profile\|exited with code [1-9]\|killed\|fork) is not supported\|EXCEPTION\|panic" | head -5 | grep . && fail "в логе: вызов вне профиля, падение программы или ошибка ядра"
    local denied
    denied=$(metric user_syscall_denied)
    [[ $denied == 0 ]] || fail "user_syscall_denied = $denied"
    return 0
}

start_server go
wait_http /nats/varz $((120 * slow)) || fail "Caddy или NATS не отвечают: $(tr -d '\r' <"$log" | grep -a 'web\[\|nats\[\|pub\[' | tail -8)"
log_has "job restore: exited with code 0" || fail "задание restore: $(tr -d '\r' <"$log" | grep -a 'restore' | tail -4)"
varz=$(curl -sS --max-time 10 "$app/nats/varz")
procs=$(json "d['gomaxprocs'], d['cores'], d['version'], d['go']" <<<"$varz")
read -r gomaxprocs cores version go <<<"$procs"
[[ $gomaxprocs == 2 && $cores == 2 ]] || fail "GOMAXPROCS $gomaxprocs, ядер $cores (ждали 2 и 2)"
start=$(date +%s%N)
body=$(curl -sS --max-time 120 -X POST "$app/api/pub?n=500") || fail "публикация"
pub_ms=$((($(date +%s%N) - start) / 1000000))
[[ $body == '{"seq":500}' ]] || fail "публикация: $body"
msgs=$(curl -sS --max-time 10 "$app/nats/jsz" | json "d['messages'], d['streams']")
[[ $msgs == "500 1" ]] || fail "JetStream: сообщений и потоков $msgs"
echo "ok   go NATS $version ($go): JetStream на томе, 500 публикаций с подтверждением за $pub_ms мс через Caddy и Bun; GOMAXPROCS $gomaxprocs на $cores ядрах"

# Статика и gzip у Caddy.
size=$(stat -c %s userland/go/www/index.html)
got=$(curl -sS --max-time 10 "$app/" | wc -c)
((got == size)) || fail "статика: $got байт вместо $size"
enc=$(curl -sS --max-time 10 -H 'Accept-Encoding: gzip' -D - -o /dev/null "$app/" | tr -d '\r' | grep -i '^content-encoding:' || true)
[[ ${enc,,} == "content-encoding: gzip" ]] || fail "gzip: '$enc'"
zipped=$(curl -sS --max-time 10 -H 'Accept-Encoding: gzip' "$app/" | wc -c)
((zipped < size / 4)) || fail "gzip: $zipped байт из $size"
wait_log "web\[[0-9]*\]: listening: sealed" 30 || fail "Caddy не запечатан"
echo "ok   go Caddy: статика $size байт, gzip до $zipped, обратный прокси, запечатан после начала слушания"

body=$(curl -sS --max-time 60 -X POST "$app/api/rows?n=100") || fail "запись в SQLite"
[[ $body == '{"rows":100}' ]] || fail "запись: $body"
# Litestream: снимок и реплика в каталоге тома (sync-interval 1 с).
wait_log "litestream\[[0-9]*\]: .*level=INFO msg=\"compaction complete\"\|litestream\[[0-9]*\]: .*snapshot written\|litestream\[[0-9]*\]: .*ltx" $((60 * slow)) || true
sleep $((5 * slow))
quiet=$(metric user_syscall_quiet)
clean_log
netlink=$(tr -d '\r' <"$log" | grep -ac "AF_NETLINK\|netlink" || true)
kill -9 $qemu; wait $qemu 2>/dev/null || true
cp "$log" "$log.boot1"

start_server go out/test-go.img
wait_http /nats/varz $((120 * slow)) || fail "после сброса не отвечает"
log_has "job restore: exited with code 0" || fail "restore после сброса: $(tr -d '\r' <"$log" | grep -a 'restore' | tail -6)"
msgs=$(curl -sS --max-time 10 "$app/nats/jsz" | json "d['messages'], d['streams']")
[[ $msgs == "500 1" ]] || fail "JetStream после сброса: $msgs"
body=$(curl -sS --max-time 120 -X POST "$app/api/pub?n=10") || fail "публикация после сброса"
[[ $body == '{"seq":510}' ]] || fail "публикация после сброса: $body"
body=$(curl -sS --max-time 30 "$app/api/rows?db=restored") || fail "восстановленная база"
[[ $body == '{"rows":100}' ]] || fail "Litestream restore: $body"
body=$(curl -sS --max-time 30 "$app/api/rows") || fail "база после сброса"
[[ $body == '{"rows":100}' ]] || fail "база после сброса: $body"
clean_log
echo "ok   go Litestream: реплика на томе, после сброса машины задание restore восстановило 100 строк; поток JetStream цел (seq 510)"
echo "ok   go: вне профиля 0, тихих ENOSYS $quiet, строк о netlink в логе $netlink"
kill $qemu; wait $qemu 2>/dev/null || true
