#!/usr/bin/env bash
# Квоты на программу в /data в QEMU (manifests/quota.toml; kernel/src/fs.rs —
# DataOwner, tmpfs/src/lib.rs — Tree::set_area, store/src/pace.rs):
#   - hog забивает /data: отказ ENOSPC раньше, чем кончится место, база db
#     продолжает фиксировать транзакции;
#   - hog создаёт имена до отказа — то же;
#   - data_mib и data_files своей области: отказ на них;
#   - какой предел сработал, сказано в логе — и у программ, и у задания;
#   - перенос файла в /data мимо счёта — EXDEV;
#   - диск ступенями медленнее (QMP): p99 транзакции рядом с массовой записью
#     соседа и самая долгая из них — против одиночной на той же скорости,
#     сосед продвигается;
#   - то же, когда сосед пишет через MAP_SHARED, без write;
#   - read() в отображённый файл доходит до диска;
#   - сосед крутит fsync: p99 — не больше нескольких фиксаций;
#   - сброс машины посреди массовой записи: подтверждённые строки на месте.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip quota: нет $BUN"; exit 0; }
source tools/env.sh
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
data=out/test-quota-data.img
rm -f "$data"
mkdir -p out
truncate -s 1G "$data"
keys=out/test-quota-ssh
rm -rf "$keys"
mkdir -p "$keys"
for k in host_ed25519 client; do ssh-keygen -q -t ed25519 -N "" -C "wsos-test-$k" -f "$keys/$k"; done
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
source tools/qemu-server.sh
# Замер задержки и тысячи имён: отладочное ядро в эмуляции тратит на имя больше
# миллисекунды, и фиксация шла бы десятки секунд.
export PROFILE=${PROFILE:-release}
export ROOTFS=$rootfs MANIFEST=manifests/quota.toml MEMORY=2G CPU=max TIMEOUT=300 APP_PORT=3000 DATA_DISK=$data QEMU_REBOOT=1 HOST_FLUSH=0
app=http://127.0.0.1:$((HOST_PORT + 2))
get() { curl --silent --show-error --fail-with-body --max-time "${2:-60}" "$app$1"; }
# Строк с образцом в логе и ожидание следующей. Только целые, до `\r`: порт
# пишет по байтам, и число в конце строки может ещё идти.
seen() { grep -ac "$1.*"$'\r' "${2:-$log}" || true; }
# Порт медленный, и на занятой машине ядро пропускает в нём строки («dropped N
# lines»); в его логе они есть. from — где нашлась последняя: порт или лог.
from=
kernel_log() {
    grep -aq "log: dropped" "$log" || return 1
    timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -i "$keys/client" wsos@127.0.0.1 log 5000 </dev/null 2>/dev/null | sed 's/\r*$/\r/' >"$log.kernel"
}
wait_log() { # образец секунд [сколько раз]
    local until=$((SECONDS + $2)) i
    for ((i = 1; ; i++)); do
        from=$log
        [[ $(seen "$1") -ge ${3:-1} ]] && return 0
        from=$log.kernel
        ((i % 5)) || { kernel_log && [[ $(seen "$1" "$from") -ge ${3:-1} ]] && return 0; }
        ((SECONDS < until)) || return 1
        sleep 1
    done
}
last() { grep -ao "$1.*"$'\r' "$from" | tail -1 | tr -d '\r'; }
phase() { get "/set?who=$1&do=$2" >/dev/null || fail "фаза $2 для $1"; }
throttle() { # байт/с на запись
    qmp block_set_io_throttle "{\"device\": \"data\", \"bps\": 0, \"bps_rd\": 0, \"bps_wr\": $1, \"iops\": 0, \"iops_rd\": 0, \"iops_wr\": 0}" >/dev/null ||
        fail "qmp block_set_io_throttle"
}
ready() {
    wait_log "quota-db: listening" 180 "${1:-1}" || fail "база не запустилась: $(tail -3 "$log")"
    for ((i = 0; i < 60; i++)); do
        get /rows 10 >/dev/null 2>&1 && return 0
        sleep 1
    done
    fail "база не отвечает"
}

# Какой предел сработал — в логе, с ключом манифеста (user/exhausted.rs).
named() { # процесс, образец
    wait_log "$1\[[0-9]*\]: $2" 10 || fail "в логе нет «$1: $2»: $(grep -a 'is used up\|no room for' "$log" | tail -5)"
}

start_server quota
trap 'rm -rf "$keys"; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
ready

wait_log "quota-filler: names stopped" 120 || fail "задание filler не остановлено пределом"
[[ $(last "quota-filler: names") == *ENOSPC* ]] || fail "$(last "quota-filler: names")"
named filler "data_files is used up: 2[0-9]* of 20 (ENOSPC)"
wait_log "WARNING: filler\[[0-9]*\]: data_files at" 20 || fail "нет предупреждения о бюджете задания"
echo "ok   задание filler: предел data_files назван в логе, бюджет задания наблюдается"

phase hog fill
wait_log "quota-hog: fill stopped" 600 || fail "заполнение не остановлено"
line=$(last "quota-hog: fill stopped")
[[ $line == *ENOSPC* ]] || fail "$line"
mib=$(grep -o '[0-9]* MiB' <<<"$line" | cut -d' ' -f1)
# 2 ГиБ памяти: под файлы 512 МиБ, области — три четверти.
((mib > 300 && mib < 400)) || fail "предел по умолчанию: $line"
out=$(get "/lat?s=5&gap=20") || fail "база при забитом соседом томе: $out"
(($(metric vol_full) == 0)) || fail "фиксации не поместились: vol_full $(metric vol_full)"
log_lacks "commit failed" || fail "$(last "commit failed")"
named hog "data_mib is used up: [0-9]* of [0-9]* MiB (ENOSPC)"
echo "ok   hog остановлен на $mib МиБ (ENOSPC), база пишет: $out"

phase hog clean
wait_log "quota-hog: cleaned" 60 || fail "hog не убрал файл"
phase hog names
wait_log "quota-hog: names stopped" 600 || fail "создание имён не остановлено"
line=$(last "quota-hog: names stopped")
# Четверть таблицы имён: на 2 ГБ без образа в памяти — 3500–4000 (на 1 ГБ — 2048).
[[ $line =~ stopped\ at\ (3[3-9][0-9][0-9]|4[01][0-9][0-9]):\ ENOSPC ]] || fail "предел имён: $line"
named hog "data_files is used up: [0-9]* of [0-9]* (ENOSPC)"
get "/lat?s=2&gap=20" >/dev/null || fail "база при исчерпанных соседом именах"
echo "ok   ${line#quota-}"

phase small move
wait_log "quota-small: rename into" 60 || fail "small не ответила"
[[ $(last "quota-small: rename") == *EXDEV* ]] || fail "$(last "quota-small: rename")"
phase small fill
wait_log "quota-small: fill stopped" 60 || fail "small: заполнение не остановлено"
[[ $(last "quota-small: fill") == *"at 3 MiB: ENOSPC"* ]] || fail "$(last "quota-small: fill")"
named small "data_mib is used up: 4 of 4 MiB (ENOSPC)"
phase small clean
wait_log "quota-small: cleaned" 60 || fail "small не убрала файл"
phase small names
wait_log "quota-small: names stopped" 60 || fail "small: имена не остановлены"
[[ $(last "quota-small: names") == *"ENOSPC"* ]] || fail "$(last "quota-small: names")"
named small "data_files is used up: 20 of 20 (ENOSPC)"
echo "ok   data_mib = 4 и data_files = 20: $(last "quota-small: names" | cut -d' ' -f2-) — своей области, перенос в /data — EXDEV"

# Задержка рядом с массовой записью. Порог — одиночная p99 и добавка: до
# фиксации соседа в полёте и в своей — по порции на ~10 мс, у самого
# медленного диска порция упирается в наименьшую (128 КиБ).
beside() { # beside СКОРОСТЬ ФАЗА — база одна и рядом с соседом в этой фазе
    local speed=$1 what=$2 n
    throttle "$speed"
    phase hog idle
    sleep 2
    alone=$(get "/lat?s=15&gap=10" 120) || fail "одиночная база: $alone"
    held=$(metric vol_writes_held)
    n=$(seen "quota-hog: $what wrote")
    phase hog "$what"
    sleep 5
    both=$(get "/lat?s=20&gap=10" 120) || fail "база рядом с записью: $both"
    held=$(($(metric vol_writes_held) - held))
    phase hog idle
    wait_log "quota-hog: $what wrote" 120 $((n + 1)) || fail "hog не закончил запись"
    wrote=$(last "quota-hog: $what wrote")
    echo "     диск $((speed >> 20)) МиБ/с (0 — без предела): одна — $alone; рядом — $both (число p50 p99 max, мс); ${wrote#quota-}, придержано $held"
    [[ $wrote =~ wrote\ ([0-9]+) ]] && ((BASH_REMATCH[1] > 0)) || fail "hog не продвигается: $wrote"
    ((held > 0)) || fail "запись соседа не придержана"
    awk -v a="$(cut -d' ' -f3 <<<"$alone")" -v b="$(cut -d' ' -f3 <<<"$both")" -v slack="${SLACK_MS:-150}" \
        'BEGIN { exit !(b <= 2 * a + slack) }' || fail "p99 рядом с записью: $both против $alone"
    # Первый fsync базы застаёт порцию, набранную, пока она молчала: 160 мс.
    awk -v a="$(cut -d' ' -f4 <<<"$alone")" -v b="$(cut -d' ' -f4 <<<"$both")" -v slack="${SLACK_MAX_MS:-350}" \
        'BEGIN { exit !(b <= 2 * a + slack) }' || fail "самая долгая транзакция рядом с записью: $both против $alone"
}
for speed in 0 41943040 10485760 5242880; do beside $speed bulk; done
for speed in 0 10485760; do beside $speed map; done
throttle 0
echo "ok   p99 транзакции рядом с массовой записью, и через MAP_SHARED, — в пределах, сосед продвигается"

alone=$(get "/lat?s=10&gap=10" 60)
phase hog sync
sleep 2
both=$(get "/lat?s=15&gap=10" 60) || fail "база рядом с fsync: $both"
phase hog idle
wait_log "quota-hog: sync made" 60 || fail "hog не закончил fsync"
awk -v a="$(cut -d' ' -f3 <<<"$alone")" -v b="$(cut -d' ' -f3 <<<"$both")" -v slack="${SLACK_MS:-150}" \
    'BEGIN { exit !(b <= 3 * a + slack) }' || fail "p99 рядом с fsync: $both против $alone"
echo "ok   сосед крутит fsync: одна — $alone; рядом — $both; $(last "quota-hog: sync made" | cut -d' ' -f2-)"

# Сброс посреди записи: подтверждённое цело.
phase hog mapread
wait_log "quota-hog: mapread" 60 || fail "read() в отображённый файл"
sum=$(last "quota-hog: mapread" | awk '{print $3}')
phase hog bulk
sleep 3
get "/lat?s=5&gap=5" >/dev/null
rows=$(get /rows)
boots=$(seen "quota-db: listening")
qmp system_reset >/dev/null || fail "qmp system_reset"
ready $((boots + 1))
[[ $(get /check) == ok ]] || fail "база повреждена: $(get /check)"
after=$(get /rows)
((${after%% *} >= ${rows%% *})) || fail "потеряны подтверждённые строки: $rows → $after"
phase hog mapsum
wait_log "quota-hog: mapsum" 60 || fail "файл после сброса не прочитан"
[[ -n $sum && $(last "quota-hog: mapsum" | awk '{print $3}') == "$sum" ]] || fail "read() в отображённый файл не дошёл до диска"
echo "ok   read() в отображённый файл после fsync переживает сброс"
echo "ok   сброс посреди записи соседа: строк $rows → $after, integrity_check ok"

log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
true
