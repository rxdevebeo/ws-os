#!/usr/bin/env bash
# Очистка свободных блоков тома (`volume trim`) в QEMU, manifests/volume.toml.
# Диск — разреженный файл: освобождённое видно по занятому им месту.
#   - файл записан и удалён — место в файле диска возвращается, программа при
#     этом вставляет строки в SQLite; второй запуск отдаёт только новое;
#   - блоки снимка остаются, пока он есть, и уходят после его удаления;
#   - сброс машины посреди очистки и повторное заполнение тома: данные целы;
#   - ошибка диска на команде очистки: том пишет дальше, данные целы.
#   DATA_BUS=blk|scsi|nvme|ahci — как в tools/test-volume.sh; у ahci очистки
#   нет, проверяется отказ
# Порядок команд и сбои на каждом шаге — store/tests/space.rs.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip volume-trim: нет $BUN"; exit 0; }
source tools/env.sh
export HOST_PORT=${HOST_PORT:-19980} DATA_BUS=${DATA_BUS:-blk}
source tools/qemu-server.sh
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
mkdir -p out
work=$(mktemp -d out/test-volume-trim.XXXXXX)
keys=$(mktemp -d)
for key in host_ed25519 client; do ssh-keygen -q -t ed25519 -N '' -f "$keys/$key"; done
cp "$keys/client.pub" "$keys/authorized_keys"
data=$work/data.img
truncate -s 256M "$data"
export WSOS_SSH_DIR=$keys ROOTFS=$rootfs MANIFEST=manifests/volume.toml MEMORY=2G CPU=max TIMEOUT=300 \
    APP_PORT=3000 DATA_DISK=$data MACHINE=q35
if [[ $DATA_BUS == nvme ]]; then
    mkdir -p "$work/config/storage"
    printf '00:09.0\nWSOS-DATA\n1\nformat\n' >"$work/config/storage/nvme-data"
    export SECRETS=$work/config
fi
app=http://127.0.0.1:$((HOST_PORT + 2))
get() { curl --silent --show-error --fail-with-body --max-time "${2:-60}" "$app$1"; }
console() {
    timeout "${CONSOLE_S:-120}" ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes \
        -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
wait_log() {
    for ((i = 0; i < $2; i++)); do
        grep -aq "$1" "$log" && return 0
        sleep 1
    done
    return 1
}
wait_metric() { # wait_metric ИМЯ СРАВНЕНИЕ ЧИСЛО СЕКУНДЫ
    local v
    for ((i = 0; i < $4; i++)); do
        v=$(metric "$1" || true)
        [[ -n $v ]] && (($v $2 $3)) && return 0
        sleep 1
    done
    return 1
}
cleanup() {
    kill -9 ${qemu:-} 2>/dev/null || true
    wait ${qemu:-} 2>/dev/null || true
    rm -rf "${keys:?}" "${work:?}"
}
trap cleanup EXIT
img=out/test-volume-trim-app.img
WSOS_TEST_ROUTES=1 WSOS_TRUST_GATEWAY=1 OUT=$img tools/build.sh >"$work/build.log" 2>&1 ||
    { tail -20 "$work/build.log"; exit 1; }
# Машина сбрасывается раз за разом: без `boot clear` ядро ушло бы в режим
# восстановления и программу не запустило.
boot() {
    start_server volume-trim "$img"
    trap cleanup EXIT
    for ((i = 0; i < 30; i++)); do console boot clear >/dev/null 2>&1 && break; sleep 1; done
    wait_log "app\[[0-9]*\]: volume app listening" 180 || fail "приложение не запустилось: $(grep -a 'app\|volume' "$log" | tail -4)"
}
reset() {
    kill -9 "$qemu"
    wait "$qemu" 2>/dev/null || true
}
held() { echo $(($(stat -c '%b * %B' "$data") >> 20)); } # МиБ, занятых файлом диска
mib=256                                                   # блоков в МиБ
fill() {
    local code
    code=$(curl --silent --output /dev/null --write-out '%{http_code}' --max-time 180 "$app/fill?name=$1&mb=$2" || true)
    [[ $code == 200 || $code == 504 ]] || fail "запись $1: HTTP $code"
    wait_metric vol_used_blocks '>=' $(($3 * mib)) 180 || fail "$1 не зафиксирован: vol_used_blocks $(metric vol_used_blocks)"
}
remove() {
    get "/rm?name=$1" >/dev/null || fail "/rm $1"
    wait_metric vol_used_blocks '<' $(($2 * mib)) 60 || fail "$1 не удалён: vol_used_blocks $(metric vol_used_blocks)"
}
checked() { # checked ДО — база цела, строки 1000..ДО на месте
    local out n
    out=$(get /check 120) || fail "/check: $out"
    [[ $out == ok ]] || fail "integrity_check: $out"
    n=$(get "/count?from=1000&to=$1")
    ((n == $1 - 999)) || fail "строк 1000..$1: $n"
}
acked() { grep -ao "burst acked [0-9]*" "$log" | tail -1 | awk '{print $3}'; }

boot
if [[ $DATA_BUS == ahci ]]; then
    out=$(console volume trim) && fail "volume trim на SATA: $out"
    grep -q "does not support discard" <<<"$out" || fail "volume trim на SATA: $out"
    echo "ok   ahci: диск без очистки — понятный отказ"
    exit 0
fi
get /init >/dev/null || fail "/init"
fill big 80 80
full=$(held)
((full >= 80)) || fail "файл диска занимает $full МиБ после записи 80"
remove big 20
(($(held) >= 80)) || fail "место освободилось до команды: $(held) МиБ"
get "/burst?from=1000" >/dev/null || fail "/burst"
wait_log "burst acked 1050" 120 || fail "поток вставок не идёт"
out=$(console volume trim) || fail "volume trim: $out"
grep -Eq '^the disk was told about 2[0-9][0-9] MiB of free space$' <<<"$out" || fail "volume trim: $out"
now=$(held)
((now < 30)) || fail "файл диска после очистки: $now МиБ"
out=$(console volume trim) || fail "второй volume trim: $out"
again=$(grep -o '[0-9]* MiB' <<<"$out" | cut -d' ' -f1)
((again < 60)) || fail "второй запуск отдал $again МиБ"
[[ $(metric vol_errors) == 0 && $(metric vol_trim_errors) == 0 ]] || fail "ошибки диска: $(metric vol_errors), $(metric vol_trim_errors)"
grep -aq "commit failed" "$log" && fail "фиксация при очистке: $(grep -a 'commit failed' "$log" | head -1)"
echo "ok   $DATA_BUS: удалены 80 МиБ: файл диска $full → $now МиБ под вставками SQLite; второй запуск отдал $again МиБ"
n=$(acked)
reset
boot
checked "$n"

# Снимок держит свои блоки.
fill kept 60 60
console volume snapshot keep >/dev/null || fail "volume snapshot"
get "/rm?name=kept" >/dev/null || fail "/rm kept"
get "/insert?k=1" >/dev/null || fail "/insert"
sleep 6
console volume trim >/dev/null || fail "volume trim со снимком"
(($(held) >= 60)) || fail "блоки снимка отданы: $(held) МиБ"
# 60 МиБ по SSH: под TCG на занятой машине — минуты.
start=$SECONDS
CONSOLE_S=600 console volume get .apps/app/kept keep >"$work/kept" ||
    fail "volume get .apps/app/kept keep: прервано за $((SECONDS - start)) с, $(stat -c %s "$work/kept") байт"
echo "     volume get: 60 МиБ за $((SECONDS - start)) с"
[[ $(stat -c %s "$work/kept") == $((60 << 20)) ]] || fail "файл снимка: $(stat -c %s "$work/kept") байт"
console volume drop keep >/dev/null || fail "volume drop"
console volume trim >/dev/null || fail "volume trim после удаления снимка"
now=$(held)
((now < 30)) || fail "файл диска после удаления снимка: $now МиБ"
echo "ok   $DATA_BUS: снимок цел после очистки, после его удаления файл диска — $now МиБ"

# Сброс посреди очистки, затем том заполняется заново.
fill big 100 100
remove big 20
get "/burst?from=$((n + 1000000))" >/dev/null || fail "/burst"
console volume trim >/dev/null 2>&1 &
trim=$!
for ((i = 0; i < 200; i++)); do (($(metric vol_trimmed_blocks) > 0)) && break; sleep 0.02; done
reset
wait "$trim" 2>/dev/null || true
boot
checked "$n"
fill again 100 100
console volume scrub >/dev/null 2>&1 || true
checked "$n"
reset
boot
checked "$n"
wait_metric vol_used_blocks '>=' $((100 * mib)) 10 || fail "again пропал: $(metric vol_used_blocks)"
echo "ok   $DATA_BUS: сброс посреди очистки и повторное заполнение: база и файл 100 МиБ целы"
reset

# Диск отвечает ошибкой на очистку.
export DATA_DISCARD_ERROR=1
boot
unset DATA_DISCARD_ERROR
out=$(console volume trim) && fail "volume trim при ошибке диска: $out"
wait_log "WARNING: trim failed" 10 || fail "об ошибке очистки не сказано: $out"
[[ $(metric vol_trim_errors) == 1 ]] || fail "vol_trim_errors $(metric vol_trim_errors)"
out=$(console volume trim) && fail "повтор после ошибки: $out"
grep -q "reboot to try again" <<<"$out" || fail "повтор после ошибки: $out"
get "/insert?k=2" >/dev/null || fail "/insert после ошибки очистки"
checked "$n"
reset
boot
checked "$n"
console volume trim >/dev/null || fail "volume trim после перезагрузки"
checked "$n"
echo "ok   $DATA_BUS: ошибка диска при очистке: том пишет дальше, данные целы, после перезагрузки очистка проходит"
exit 0
