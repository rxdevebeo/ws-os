#!/usr/bin/env bash
# Большая фиксация тома (manifests/volume.toml, userland/js/volume.js):
#   - файл в 300 МиБ пишется на диск, не останавливая исполнитель ядра;
#   - фиксация — снимок на один момент: программа всё время переписывает и
#     усекает файл в 160 МиБ, машину сбрасывают, и после загрузки три файла
#     соответствуют одному месту в потоке записей;
#   - короткая транзакция пишет столько блоков, сколько изменила, а не таблицу
#     сумм всего тома.
#   DATA_BUS=blk, scsi, nvme.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip volume-snapshot: нет $BUN"; exit 0; }
source tools/env.sh
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
data=out/test-volume-snapshot-data.img
rm -f "$data"
mkdir -p out
truncate -s 2G "$data"
source tools/qemu-server.sh
export ROOTFS=$rootfs MANIFEST=manifests/volume.toml MEMORY=3G CPU=max TIMEOUT=600 APP_PORT=3000 DATA_DISK=$data
export DATA_BUS=${DATA_BUS:-scsi} FEATURES=short-trial PROFILE=${PROFILE:-release}
if [[ $DATA_BUS == nvme ]]; then
    # Том на NVMe ядро берёт только назначенный.
    export SECRETS=out/test-volume-snapshot-config
    mkdir -p "$SECRETS/storage"
    printf '00:09.0\nWSOS-DATA\n1\nformat\n' >"$SECRETS/storage/nvme-data"
fi
app=http://127.0.0.1:$((HOST_PORT + 2))
get() { curl --silent --show-error --fail-with-body --max-time "${2:-60}" "$app$1"; }
wait_log() {
    for ((i = 0; i < $2; i++)); do
        grep -aq "$1" "$log" && return 0
        sleep 1
    done
    return 1
}
boot() {
    start_server "volume-snapshot"
    wait_log "app\[[0-9]*\]: volume app listening" 180 || fail "приложение не запустилось: $(grep -a 'app\|volume' "$log" | grep -v metrics: | tail -4)"
}
# Ждёт, пока число фиксаций вырастет на $1.
commits() {
    local from now
    from=$(metric vol_commits)
    for ((i = 0; i < 600; i++)); do
        now=$(metric vol_commits) || true
        [[ -n $now ]] && ((now >= from + $1)) && return 0
        sleep 0.2
    done
    fail "фиксаций нет: $from → $now"
}

mb=160
# Когда сбрасывать: после скольких фиксаций и через сколько ещё. Сбросов три:
# после четвёртого подряд ядро загрузилось бы в режим восстановления.
first=1
for after in "1 0.4" "2 1.3" "1 2.9"; do
    read -r count pause <<<"$after"
    boot
    if ((!first)); then
        out=$(get "/churned?mb=$mb" 120) || fail "/churned: $out"
        [[ $out == ok* ]] || fail "после сброса файлы не соответствуют одному моменту: $out"
        echo "ok   после сброса: $out"
    fi
    first=0
    get "/churn?mb=$mb" >/dev/null || fail "/churn"
    commits "$count"
    sleep "$pause"
    kill -9 $qemu
    wait $qemu 2>/dev/null || true
    # Лог — после сброса: ожидание его затихания сдвинуло бы сам сброс.
    log_lacks "churn failed" || fail "запись не удалась"
    log_lacks "commit failed" || fail "фиксация не удалась"
done
boot
out=$(get "/churned?mb=$mb" 120) || fail "/churned: $out"
[[ $out == ok* ]] || fail "после сброса файлы не соответствуют одному моменту: $out"
echo "ok   после сброса: $out"

get "/fill?name=big&mb=300" 180 >/dev/null || fail "запись big"
get /init >/dev/null || fail "/init"
before=$(metric loop_us_max)
commits 1
wait_log "boot: boot confirmed" 120 || fail "загрузка не подтверждена: $(grep -a 'boot:' "$log" | tail -3)"
loop=$(metric loop_us_max)
((loop <= before || loop < ${LOOP_US:-100000})) || fail "фиксация держала исполнитель $loop мкс"
get "/insert?k=1" >/dev/null || fail "/insert"
commits 1
read -r writes0 commits0 < <(echo "$(metric vol_writes) $(metric vol_commits)")
ms=$(get "/bench?n=200") || fail "/bench: $ms"
read -r writes1 commits1 < <(echo "$(metric vol_writes) $(metric vol_commits)")
per=$(((writes1 - writes0) / (commits1 - commits0)))
((per < 30)) || fail "фиксация вставки записала $per блоков"
echo "ok   файл 300 МиБ: исполнитель занят не дольше $loop мкс; вставка — $ms мс, $per блоков на фиксацию"
