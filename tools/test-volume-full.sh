#!/usr/bin/env bash
# Том заполнен программой (manifests/volume.toml, userland/js/volume.js):
# фиксация данных не помещается, каждые 5 с повторяется. Неудачная попытка не
# должна занимать исполнитель ядра: сервер ядра отвечает быстро всё время,
# пока том полон. Служебные файлы ядра записываются и тогда: изменение доступа
# к SSH сохранено и действует после сброса. На томе, полном до запаса ядра,
# удаление тысяч файлов проходит.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip volume-full: нет $BUN"; exit 0; }
source tools/env.sh
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
mkdir -p out
data=out/test-volume-full-data.img
rm -f "$data"
truncate -s 256M "$data"
keys=out/test-volume-full-ssh
rm -rf "$keys"
mkdir -p "$keys"
for k in host_ed25519 client; do ssh-keygen -q -t ed25519 -N "" -C "wsos-test-$k" -f "$keys/$k"; done
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
source tools/qemu-server.sh
export ROOTFS=$rootfs MANIFEST=manifests/volume.toml MEMORY=2G CPU=max TIMEOUT=300 APP_PORT=3000 DATA_DISK=$data
app=http://127.0.0.1:$((HOST_PORT + 2))
console() {
    timeout 120 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
get() { curl --silent --show-error --fail-with-body --max-time "${2:-60}" "$app$1"; }
start_server "volume-full"
wait_log "app\[[0-9]*\]: volume app listening" 180 || fail "приложение не запустилось: $(grep -a 'app\|volume' "$log" | tail -4)"

used0=$(metric vol_used_blocks)
# На медленной машине запись дольше срока ответа шлюза — 504, а программа пишет
# дальше. Мера успеха — зафиксированные блоки, как в test-volume.sh.
code=$(curl --silent --output /dev/null --write-out '%{http_code}' --max-time 180 "$app/fill?name=big1&mb=120" || true)
[[ $code == 200 || $code == 504 ]] || fail "запись big1: HTTP $code"
for ((i = 0; i < 180; i++)); do
    used=$(metric vol_used_blocks) || true
    [[ -n $used ]] && ((used >= used0 + 112 * 256)) && break
    sleep 1
done
((i < 180)) || fail "big1 не зафиксирован: vol_used_blocks $used, было $used0"
full0=$(metric vol_full)
get "/fill?name=big2&mb=260" 180 >/dev/null 2>&1 || true
full1=
for ((i = 0; i < 180; i++)); do
    full1=$(metric vol_full) || true
    # Пустой ответ (метрики не успели) — ещё не готово.
    [[ -n $full1 ]] && ((full1 > full0)) && break
    sleep 1
done
[[ -n $full1 ]] && ((full1 > full0)) || fail "нехватка места не замечена: vol_full $(metric vol_full)"
# 30 с полного тома: не меньше 4 неудачных фиксаций.
worst=0
end=$((SECONDS + 30))
while ((SECONDS < end)); do
    t=$(curl --silent --output /dev/null --max-time 10 --write-out '%{time_total}' "$url/healthz") || fail "/healthz при полном томе"
    ms=$(awk -v t="$t" 'BEGIN { printf "%d", t * 1000 }')
    ((ms > worst)) && worst=$ms
    sleep 0.2
done
full2=$(metric vol_full)
log_lacks "watchdog: .*stuck" || fail "сторож исполнителя: $(grep -a 'watchdog' "$log" | tail -1)"
((full2 - full1 >= 3)) || fail "фиксации на полном томе не повторялись: vol_full $full1 → $full2"
((worst < ${WORST_MS:-1000})) || fail "/healthz при полном томе ждал $worst мс"
# Порт отстаёт от событий: этих строк на нём может ещё не быть. Число — только в отчёт.
slowest=$(grep -ao "commit failed: NoSpace ([0-9]* ms)" "$log" | grep -o "[0-9]* ms" | sort -n | tail -1) || true
echo "ok   том полон ($((full2 - full1)) неудачных фиксаций за 30 с, самая долгая — ${slowest:-ещё не на порту}): /healthz ядра — до $worst мс"

# Сначала — свой адрес: список, который не пускает эту же сессию, ядро не примет.
out=$(console allow ssh add 10.0.2.0/24) || fail "allow ssh add: $out"
out=$(console allow ssh add 198.51.100.0/24) || fail "allow ssh add: $out"
out=$(console rules confirm) || fail "правила при полном томе не сохранены: $out"
grep -q "saved on the data volume" <<<"$out" || fail "правила при полном томе не сохранены: $out"
[[ $(metric vol_full) -gt $full2 ]] || fail "том уже не полон: проверка ничего не значит"
kill -9 "$qemu"
wait "$qemu" 2>/dev/null || true
start_server "volume-full"
out=$(console rules) || fail "rules после сброса: $out"
grep -q "^allow ssh .*198.51.100.0/24" <<<"$out" || fail "изменение, сохранённое при полном томе, потеряно: $out"
echo "ok   том полон: изменение доступа к SSH записано и пережило сброс"

# brimmed ЧТО ПАРАМЕТРЫ — удаление ЧТО на томе, полном до запаса ядра.
brimmed() {
    local size filled ms since
    kill -9 "$qemu"
    wait "$qemu" 2>/dev/null || true
    rm -f "$data"
    truncate -s 256M "$data"
    start_server "volume-full"
    wait_log "app\[[0-9]*\]: volume app listening" 180 || fail "приложение не запустилось: $(grep -a 'app\|volume' "$log" | tail -4)"
    since=$SECONDS
    size=$(get "/brim?n=${FILES:-3000}$2" 280) || fail "$1: заполнение: $size"
    ((size > 100 << 20)) || fail "$1: том не заполнен: brim.dat $size"
    [[ $(get /brimmed) != 0 ]] || fail "$1: удалять нечего"
    filled=$((SECONDS - since))
    # Место переписанного возвращается само: ждать, пока вернётся.
    sleep 15
    ms=$(get /unbrim 120) || fail "$1: удаление на полном томе: $ms; $(grep -a 'volume:' "$log" | tail -3)"
    kill -9 "$qemu"
    wait "$qemu" 2>/dev/null || true
    start_server "volume-full"
    wait_log "app\[[0-9]*\]: volume app listening" 180 || fail "приложение не запустилось: $(grep -a 'app\|volume' "$log" | tail -4)"
    [[ $(get /brimmed) == 0 ]] || fail "$1: удалённое на полном томе вернулось: $(get /brimmed)"
    echo "ok   том полон до запаса ядра: ${FILES:-3000} удалений ($1) записаны за $ms мс и пережили сброс (заполнение — $filled с)"
}
brimmed "файлы" ""
brimmed "пустые каталоги" "&dirs=1"
