#!/usr/bin/env bash
# Расширение тома на ходу (`volume grow`) в QEMU, manifests/volume.toml:
#   - диск увеличен через QMP (`block_resize`, как в панели провайдера), пока
#     SQLite пишет: ни одной неудачной фиксации, после `volume grow` на том
#     помещается то, что не помещалось;
#   - сброс машины сразу после роста: новый размер, данные целы;
#   - диск увеличен у выключенной машины: том растёт при загрузке;
#   - непрочитанный отчёт о сбое ядра переживает рост.
#   DATA_BUS=blk|scsi|nvme — как в tools/test-volume.sh; у nvme QEMU размера на
#   ходу не меняет, рост — только при загрузке
# Сбой питания на каждой записи роста — store/tests/space.rs.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip volume-grow: нет $BUN"; exit 0; }
source tools/env.sh
export HOST_PORT=${HOST_PORT:-19880} DATA_BUS=${DATA_BUS:-blk}
source tools/qemu-server.sh
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
mkdir -p out
work=$(mktemp -d out/test-volume-grow.XXXXXX)
keys=$(mktemp -d)
for key in host_ed25519 client; do ssh-keygen -q -t ed25519 -N '' -f "$keys/$key"; done
cp "$keys/client.pub" "$keys/authorized_keys"
data=$work/data.img
truncate -s 160M "$data"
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
    timeout 120 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no \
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
    for ((i = 0; i < $4; i++)); do
        local v
        v=$(metric "$1" || true)
        [[ -n $v ]] && (($v $2 $3)) && return 0
        sleep 1
    done
    return 1
}
# Имя образа — по сборке: второй раз он не собирается.
boot() {
    local img=out/test-volume-grow-app.img
    if [[ -e $work/built ]]; then start_server volume-grow "$img"; else
        WSOS_TEST_ROUTES=1 WSOS_TRUST_GATEWAY=1 OUT=$img tools/build.sh >"$work/build.log" 2>&1 ||
            { tail -20 "$work/build.log"; exit 1; }
        touch "$work/built"
        start_server volume-grow "$img"
    fi
    trap cleanup EXIT
    wait_log "app\[[0-9]*\]: volume app listening" 180 || fail "приложение не запустилось: $(grep -a 'app\|volume' "$log" | tail -4)"
}
cleanup() {
    kill -9 ${qemu:-} 2>/dev/null || true
    wait ${qemu:-} 2>/dev/null || true
    rm -rf "${keys:?}" "${work:?}"
}
trap cleanup EXIT
reset() {
    kill -9 "$qemu"
    wait "$qemu" 2>/dev/null || true
    cat "$log" >>"$work/all.log"
}
resize() { qmp block_resize "{\"device\": \"data\", \"size\": $(($1 << 20))}" >/dev/null || fail "qmp block_resize"; }
mib=256 # блоков в МиБ

boot
[[ $(metric vol_blocks) == $((160 * mib)) ]] || fail "vol_blocks $(metric vol_blocks)"
get /init >/dev/null || fail "/init"
if [[ $DATA_BUS != nvme ]]; then
    out=$(console volume grow) || fail "volume grow без роста: $out"
    [[ $out == "the disk has no new space: the volume has 160 MiB" ]] || fail "volume grow без роста: $out"
    get "/burst?from=1000" >/dev/null || fail "/burst"
    wait_log "burst acked 1050" 120 || fail "поток вставок не идёт"
    errors=$(metric vol_errors)
    resize 240
    n=$(grep -ac "burst acked" "$log")
    for ((i = 0; i < 60; i++)); do (($(grep -ac "burst acked" "$log") > n + 1)) && break; sleep 1; done
    (($(grep -ac "burst acked" "$log") > n + 1)) || fail "вставки остановились после увеличения диска: $(grep -a 'app\[\|volume\|blk' "$log" | tail -3)"
    grep -aq "commit failed" "$log" && fail "фиксация после увеличения диска: $(grep -a 'commit failed' "$log" | head -1)"
    [[ $(metric vol_errors) == "$errors" ]] || fail "ошибки диска после увеличения: $errors → $(metric vol_errors)"
    [[ $(metric vol_blocks) == $((160 * mib)) ]] || fail "том вырос без команды"
    out=$(console volume grow) || fail "volume grow: $out"
    [[ $out == "volume grown from 160 to 240 MiB" ]] || fail "volume grow: $out"
    [[ $(metric vol_blocks) == $((240 * mib)) ]] || fail "vol_blocks после роста: $(metric vol_blocks)"
    echo "ok   $DATA_BUS: диск увеличен под нагрузкой, фиксации без ошибок; том вырос с 160 до 240 МиБ без перезагрузки"
    code=$(curl --silent --output /dev/null --write-out '%{http_code}' --max-time 180 "$app/fill?name=big&mb=170" || true)
    [[ $code == 200 || $code == 504 ]] || fail "запись big: HTTP $code"
    wait_metric vol_used_blocks '>=' $((170 * mib)) 180 || fail "170 МиБ не зафиксированы: vol_used_blocks $(metric vol_used_blocks)"
    (($(metric vol_full) == 0)) || fail "vol_full $(metric vol_full)"
    # Ещё рост и сброс сразу после ответа.
    resize 320
    out=$(console volume grow) || fail "второй volume grow: $out"
    acked=$(grep -ao "burst acked [0-9]*" "$log" | tail -1 | awk '{print $3}')
    reset
    boot
    [[ $(metric vol_blocks) == $((320 * mib)) ]] || fail "vol_blocks после сброса: $(metric vol_blocks)"
    grep -aq "the disk has grown" "$log" && fail "том рос ещё раз при загрузке"
    out=$(get /check 120) || fail "/check: $out"
    [[ $out == ok ]] || fail "integrity_check: $out"
    n=$(get "/count?from=1000&to=$acked")
    ((n == acked - 999)) || fail "строк 1000..$acked: $n"
    wait_metric vol_used_blocks '>=' $((170 * mib)) 10 || fail "big пропал: vol_used_blocks $(metric vol_used_blocks)"
    echo "ok   $DATA_BUS: сброс сразу после роста до 320 МиБ: integrity_check ok, строки 1000..$acked и файл 170 МиБ на месте"
else
    get "/insert?k=1" >/dev/null || fail "/insert"
fi

# Выключенная машина: рост при загрузке.
reset
truncate -s 400M "$data"
boot
wait_log "volume: the disk has grown: 400 MiB instead of [0-9]* on /data" 30 || fail "рост при загрузке: $(grep -a 'volume:' "$log" | tail -3)"
[[ $(metric vol_blocks) == $((400 * mib)) ]] || fail "vol_blocks $(metric vol_blocks)"
out=$(get /check 120) || fail "/check: $out"
[[ $out == ok ]] || fail "integrity_check: $out"
echo "ok   $DATA_BUS: диск увеличен у выключенной машины: том вырос при загрузке до 400 МиБ"
reset

# Непрочитанный отчёт о сбое ядра переживает рост.
FEATURES=watchdog-test start_server volume-grow-wd
trap cleanup EXIT
for ((i = 0; i < 120; i++)); do
    kill -0 "$qemu" 2>/dev/null || break
    sleep 1
done
kill -0 "$qemu" 2>/dev/null && fail "сторож не сбросил машину"
log_has "crash report saved on the data volume" || fail "отчёт о сбое не записан: $(tail -3 "$log")"
truncate -s 450M "$data"
# Вторая загрузка отчёт уже видела: за новый сбой его не выдаёт.
report="boot: WARNING: the previous boot ended with a kernel failure after [0-9]* s"
for round in 1 2; do
    start_server volume-grow out/test-volume-grow-app.img
    trap cleanup EXIT
    wait_log "$report" 30 ||
        fail "отчёт не прочитан (загрузка $round): $(grep -a 'boot\|crash\|volume:' "$log" | tail -4)"
    wait_metric vol_blocks == $((450 * mib)) 30 || fail "vol_blocks $(metric vol_blocks)"
    reset
    report="boot: WARNING: the report of a kernel failure at .* is still kept"
done
echo "ok   $DATA_BUS: непрочитанный отчёт о сбое пережил рост диска"
grep -av "the previous boot ended with a kernel failure" "$work/all.log" | grep -aq "EXCEPTION\|panicked" && fail "ошибка в логе ядра"
exit 0
