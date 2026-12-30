#!/usr/bin/env bash
# Этап 10 в QEMU (manifests/volume.toml, userland/js/volume.js): том данных
# на отдельном диске.
#   - пустой диск размечается, /data виден программе;
#   - SQLite в режиме WAL (MAP_SHARED на файле тома, блокировки fcntl,
#     fsync): подтверждённые транзакции, затем сброс машины (kill QEMU)
#     посреди потока вставок; после загрузки — PRAGMA integrity_check и все
#     подтверждённые до сброса строки на месте;
#   - замена файла через rename после fsync: после сброса — новый файл целиком;
#   - права файла с двумя именами и сами ссылки — после сброса те же;
#   - перенос каталога из 2000 файлов (TREE; без KVM — 100): после сброса — всё под новым именем;
#   - скорость: мс на транзакцию с fsync;
#   - fsync файла в /tmp диск не занимает, а файла и каталога в /data — фиксирует.
#   DATA_BUS=scsi — диск за контроллером virtio-scsi (как у Hetzner Cloud),
#   ahci — диск SATA на порту 2 (FIRMWARE=bios: загрузочный образ на
#   порту 0, его том не трогает), по умолчанию virtio-blk.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip volume: нет $BUN"; exit 0; }
source tools/env.sh
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
data=out/test-volume-data.img
rm -f "$data"
mkdir -p out
truncate -s 256M "$data"
source tools/qemu-server.sh
export ROOTFS=$rootfs MANIFEST=manifests/volume.toml MEMORY=2G CPU=max TIMEOUT=480 WSOS_DISK_PATIENCE_S=60 APP_PORT=3000 DATA_DISK=$data
export DATA_BUS=${DATA_BUS:-blk}
app=http://127.0.0.1:$((HOST_PORT + 2))
# Без KVM отладочное ядро не успевает создать 2000 файлов, а прочитать — и 400,
# за срок ответа входной точки (30 с).
tree=${TREE:-2000}
[[ ${WSOS_QEMU_ACCEL:-auto} != tcg && -w /dev/kvm ]] || tree=${TREE:-100}
get() { curl --silent --show-error --fail-with-body --max-time "${2:-180}" "$app$1"; }
boot() {
    start_server "volume"
    wait_log "app\[[0-9]*\]: volume app listening" 180 || fail "приложение не запустилось: $(grep -a 'app\|volume' "$log" | tail -4)"
}

# Первая загрузка: пустой диск размечается.
boot
log_has "volume: .*blank disk formatted" || fail "диск не размечен: $(grep -a 'volume\|blk' "$log" | head -5)"
out=$(get /init) || fail "/init: $out"
grep -q '"wal"' <<<"$out" || fail "режим WAL не включён: $out"
for k in $(seq 1 50); do
    out=$(get "/insert?k=$k") || fail "вставка $k: $out"
done
out=$(get "/file?name=config.json&data=v1") || fail "файл v1: $out"
out=$(get "/file?name=config.json&data=v2") || fail "файл v2: $out"
moved=$(get "/tree?n=$tree" 240) || fail "/tree: $moved"
out=$(get "/moved?n=$tree") || fail "/moved: $out"
[[ $out == ok ]] || fail "перенос каталога: $out"
echo "ok   каталог из $tree файлов перенесён за $moved мс"
# Права, изменённые через одно имя файла, — у всех его имён и после загрузки,
# какое бы имя ни шло первым.
for pair in "m-a m-z" "n-z n-a"; do
    read -r first second <<<"$pair"
    get "/file?name=$first&data=x" >/dev/null || fail "файл $first"
    out="$(get "/link?from=/data/$first&to=/data/$second")$(get "/fs?op=chmod&a=/data/$first")"
    [[ $out == okok ]] || fail "ссылка и chmod $first: $out"
    out=$(get "/fs?op=names&a=/data/$first&b=/data/$second")
    [[ $out == "777/2 777/2 same" ]] || fail "имена одного файла различаются: $out"
done
get "/file?name=linked&data=x" >/dev/null || fail "фиксация ссылок"
ms=$(get "/bench?n=50")
echo "ok   том размечен, WAL, 50 транзакций подтверждены; транзакция с fsync — $ms мс"

# fsync вне тома: рядом всегда есть несохранённая страница /data, и фиксация по
# такому fsync была бы видна в счётчике. Фоновые — раз в 5 с.
commits_by() { # commits_by НА_ЧЁМ — фиксаций за 40 fsync и сколько мс они шли
    local before took
    before=$(metric vol_commits)
    took=$(get "/elsewhere?n=40&on=$1") || fail "/elsewhere $1: $took"
    echo "$(($(metric vol_commits) - before)) $(number "$took")"
}
for on in file dir; do
    read -r commits took < <(commits_by $on)
    ((commits >= 38)) || fail "40 fsync ($on в /data) — фиксаций $commits"
done
read -r commits took < <(commits_by tmp)
most=$((took / 5000 + 2))
((most < 20)) || fail "40 fsync в /tmp шли $took мс: фоновых фиксаций слишком много для проверки"
((commits <= most)) || fail "40 fsync файла в /tmp — фиксаций тома $commits за $took мс"
echo "ok   fsync: файл и каталог /data фиксируют том, файл /tmp — нет (фиксаций $commits за $took мс)"

# Поток вставок и сброс машины посреди него.
get "/burst?from=1000" >/dev/null || fail "/burst"
wait_log "burst acked 1150" 120 || fail "поток вставок не идёт: $(grep -a 'burst\|app\[' "$log" | tail -3)"
# Пока идут вставки с fsync: сервер ядра отвечает (фиксация не останавливает
# исполнитель). Сколько ждали ответа — наибольшее из 40 запросов.
worst=0
for _ in $(seq 1 40); do
    t=$(curl --silent --output /dev/null --max-time 10 --write-out '%{time_total}' "$url/healthz") || fail "/healthz во время вставок"
    ms=$(awk -v t="$t" 'BEGIN { printf "%d", t * 1000 }')
    ((ms > worst)) && worst=$ms
done
acked=$(log_last "burst acked [0-9]*" | awk '{print $3}')
metrics=$(curl --silent --max-time 5 "$url/metrics" | grep -E '^vol_(commits|writes|flushes|errors|commit_us_max|used_blocks) ' | tr '\n' ' ')
for name in vol_reads vol_writes vol_flushes; do
    (($(metric $name) > 0)) || fail "$name $(metric $name): диск $DATA_BUS работает, а счётчик стоит"
done
(($(metric vol_errors) == 0)) || fail "vol_errors $(metric vol_errors) на исправном диске"
kill -9 $qemu
cp "$log" "$log.boot1"
wait $qemu 2>/dev/null || true
echo "ok   сброс машины во время вставок (подтверждено до k=$acked); /healthz ядра во время вставок — до $worst мс"

# Вторая загрузка: тот же диск.
boot
log_has "volume: .*generation [0-9]*, " || fail "том не смонтирован: $(grep -a 'volume' "$log" | head -3)"
log_lacks "blank disk formatted" || fail "том размечен заново"
out=$(get /check 120) || fail "/check: $out"
[[ $out == ok ]] || fail "integrity_check: $out"
n=$(get "/count?from=1&to=50")
((n == 50)) || fail "строк 1..50: $n из 50"
n=$(get "/count?from=1000&to=$acked")
((n == acked - 1000 + 1)) || fail "потеряны подтверждённые строки: в 1000..$acked их $n из $((acked - 1000 + 1))"
read -r total _ < <(get /count)
out=$(get "/read?name=config.json") || fail "config.json: $out"
[[ $out == v2 ]] || fail "config.json после сброса: $out"
out=$(get "/moved?n=$tree" 120) || fail "/moved после сброса: $out"
[[ $out == ok ]] || fail "перенос каталога после сброса: $out"
for pair in "m-a m-z" "n-z n-a"; do
    read -r first second <<<"$pair"
    out=$(get "/fs?op=names&a=/data/$first&b=/data/$second")
    [[ $out == "777/2 777/2 same" ]] || fail "права или ссылки $first потеряны после сброса: $out"
done
out=$(get /volume)
grep -q "^config.json.tmp$" <<<"$out" && fail "остался временный файл: $out"
echo "ok   после сброса: integrity_check ok, все подтверждённые строки на месте (1..50, 1000..$acked; всего $total), config.json — v2"
echo "ok   до сброса: $metrics"
slow=$(grep -ac "volume: slow commit" "$log.boot1" || true)
((slow == 0)) || echo "     фиксаций дольше 100 мс: $slow, самая долгая: $(grep -ao 'slow commit: [0-9]* ms.*' "$log.boot1" | sort -t: -k2 -n | tail -1)"
# Х2: диск подвис (QMP: предел 1 байт/с на диск тома). Дольше 30 с — ядро ждёт,
# запись доходит без ошибки. Дольше срока (в сборке теста — 60 с) —
# очередь сбрасывается; когда диск снова отвечает, она инициализируется
# заново, и фиксации идут дальше без перезагрузки.
throttle() {
    qmp block_set_io_throttle "{\"device\": \"data\", \"bps\": 0, \"bps_rd\": 0, \"bps_wr\": $1, \"iops\": 0, \"iops_rd\": 0, \"iops_wr\": 0}" >/dev/null ||
        fail "qmp block_set_io_throttle"
}
if [[ $DATA_BUS == ahci ]]; then
    echo "skip диск подвис: сброс очереди есть только у virtio (у AHCI — перезапуск порта по таймауту команды)"
else
if [[ $DATA_BUS == nvme ]]; then # сбрасывается контроллер
    hung="nvme: ns 1: command timeout; controller offline" back="nvme: .*controller reinitialized"
else
    hung="blk: ERROR: disk queue .*no response in 60 s, device reset" back="blk: disk queue .*device reinitialized"
fi
dma=$(metric virtio_dma_pages)
read -r slow0 errors0 resets0 < <(echo "$(metric blk_slow) $(metric vol_errors) $(metric blk_resets)")
throttle 1
get "/file?name=wait.txt&data=w" 120 >/dev/null 2>&1 &
stalled=$!
# По счётчику, а не по логу: COM1 отстаёт от занятой машины, и строка могла
# прийти, когда срок уже истёк.
for ((i = 0; i < 120; i++)); do
    now=$(metric blk_slow) && [[ -n $now ]] && ((now > slow0)) && break
    sleep 0.5
done
((now > slow0)) || fail "blk_slow не вырос"
sleep 5
throttle 0
wait $stalled 2>/dev/null || true
for _ in $(seq 1 30); do
    [[ $(get "/read?name=wait.txt") == w ]] && break
    sleep 1
done
[[ $(get "/read?name=wait.txt") == w ]] || fail "wait.txt не записан"
wait_log "blk: WARNING: .*no answer for [0-9]* s, still waiting" 120 || fail "молчащий диск не назван: $(grep -a 'blk\|nvme\|volume' "$log" | tail -3)"
[[ $(metric vol_errors) == "$errors0" && $(metric blk_resets) == "$resets0" ]] ||
    fail "диск молчал дольше 30 с, и это дало ошибку: vol_errors $errors0 → $(metric vol_errors), blk_resets $resets0 → $(metric blk_resets)"
echo "ok   диск молчал дольше 30 с: запись дождалась, ошибок нет"
throttle 1
get "/file?name=stall.txt&data=s" 120 >/dev/null 2>&1 &
stalled=$!
wait_log "$hung" 120 || fail "подвисший диск не сброшен: $(grep -a 'blk\|nvme\|volume' "$log" | tail -3)"
throttle 0
wait $stalled 2>/dev/null || true
for _ in $(seq 1 30); do
    get "/file?name=after.txt&data=back" 30 >/dev/null 2>&1 && break
    sleep 2
done
wait_log "$back" 60 || fail "диск не инициализирован заново: $(grep -a 'blk\|nvme' "$log" | tail -3)"
out=$(get "/read?name=after.txt") || fail "после оживления диска: $out"
[[ $out == back ]] || fail "after.txt: $out"
commits=$(curl --silent --max-time 5 "$url/metrics" | awk '/^vol_commits /{print $2}')
get "/file?name=after2.txt&data=again" 30 >/dev/null || fail "запись после оживления"
sleep 7
commits2=$(curl --silent --max-time 5 "$url/metrics" | awk '/^vol_commits /{print $2}')
((commits2 > commits)) || fail "фиксации не идут после оживления диска: vol_commits $commits → $commits2"
[[ -n $dma && $(metric virtio_dma_pages) == "$dma" ]] || fail "оживление диска взяло новые страницы DMA: $dma → $(metric virtio_dma_pages)"
echo "ok   диск подвис: он сброшен и инициализирован заново, фиксации идут (vol_commits $commits → $commits2)"
fi

# Х3: том заполнен программой. 120 МиБ зафиксированы; ещё 260 МиБ на диск
# 256 МиБ не помещаются — фиксируются только файлы ядра (vol_full). Удаление
# зафиксированного файла проходит и в этом режиме: блоки освобождаются (иначе
# ливлок — повтор полной фиксации каждые 5 с без толку).
wait_used() { # wait_used СРАВНЕНИЕ БЛОКИ СЕКУНДЫ
    for ((i = 0; i < $3; i++)); do
        local used
        used=$(metric vol_used_blocks) || true
        # Пустой ответ (метрики не успели за занятым диском) — ещё не готово.
        [[ -n $used ]] && (( used $1 $2 )) && return 0
        sleep 1
    done
    return 1
}
used0=$(metric vol_used_blocks)
# Как с big2 ниже: в медленной эмуляции (QEMU без KVM, диск AHCI) запись
# дольше срока ответа шлюза — 504, а программа пишет дальше. Мера успеха —
# зафиксированные блоки, не код ответа.
code=$(curl --silent --output /dev/null --write-out '%{http_code}' --max-time 180 "$app/fill?name=big1&mb=120" || true)
[[ $code == 200 || $code == 504 ]] || fail "запись big1: HTTP $code"
# Меньше 120: блоки прежних состояний, бывшие в $used0, к этому времени свободны;
# том держит их до 1024 (TIDY в volume/commit.rs) и остывающие последней фиксации.
wait_used '>=' $((used0 + 112 * 256)) 180 || fail "big1 не зафиксирован: vol_used_blocks $(metric vol_used_blocks), было $used0"
full0=$(metric vol_full)
# В медленной эмуляции запись идёт дольше предела шлюза (60 с): он отвечает
# 504, а программа пишет дальше.
get "/fill?name=big2&mb=260" 180 >/dev/null 2>&1 || true
for ((i = 0; i < 120; i++)); do (( $(metric vol_full) > full0 )) && break; sleep 1; done
(( $(metric vol_full) > full0 )) || fail "нехватка места не замечена: vol_full $(metric vol_full)"
# Начало big2 могло зафиксироваться, пока он писался (в медленном QEMU — больше
# 50 МиБ), поэтому мера — сколько освободилось, а не сколько осталось.
full=
for ((i = 0; i < 30; i++)); do full=$(metric vol_used_blocks); [[ -n $full ]] && break; sleep 1; done
[[ -n $full ]] || fail "нет vol_used_blocks на заполненном томе"
get "/rm?name=big1" >/dev/null || fail "удаление big1"
wait_used '<' $((full - 110 * 256)) 60 || fail "удаление при заполненном томе не зафиксировано: vol_used_blocks $(metric vol_used_blocks), было $full"
get "/rm?name=big2" >/dev/null || fail "удаление big2"
echo "ok   том заполнен: фиксируются только файлы ядра (vol_full $(metric vol_full)), удаление зафиксированного файла освобождает блоки"

# Этап 16: отчёт о сбое ядра на томе. Сборка watchdog-test: задача
# исполнителя зависает, сторож CPU 0 сбрасывает машину — перед сбросом хвост
# лога пишется на диск тома; следующая загрузка его показывает.
kill $qemu
wait $qemu 2>/dev/null || true
cp "$log" "$log.boot2"
export FEATURES=watchdog-test
start_server volume-wd
unset FEATURES
for ((i = 0; i < 90; i++)); do
    kill -0 $qemu 2>/dev/null || break
    sleep 1
done
kill -0 $qemu 2>/dev/null && fail "сторож не сбросил машину за 90 с"
log_has "crash report saved on the data volume" || fail "отчёт о сбое не записан: $(tail -3 "$log")"
cp "$log" "$log.wd"
# Три неподтверждённые загрузки подряд (две убиты, третья — сторож): эта —
# в режиме восстановления, программа не стартует; нужны лог и метрики ядра.
start_server volume
wait_log "boot: WARNING: the previous boot ended with a kernel failure after [0-9]* s" 30 ||
    fail "отчёт прошлой загрузки не прочитан: $(grep -a 'boot\|crash' "$log" | tail -3)"
[[ $(metric boot_kernel_failed) == 1 ]] || fail "boot_kernel_failed=$(metric boot_kernel_failed)"
echo "ok   сбой ядра (сторож CPU 0): отчёт записан на диск тома, после загрузки — в логе и boot_kernel_failed=1"
# Следующая загрузка: отчёт не погашен, но сбой был не в прошлой.
kill $qemu
wait $qemu 2>/dev/null || true
cp "$log" "$log.boot3a"
start_server volume
wait_log "boot: WARNING: the report of a kernel failure at .* is still kept" 30 ||
    fail "старый отчёт не назван старым: $(grep -a 'boot\|crash' "$log" | tail -3)"
log_lacks "the previous boot ended with a kernel failure" || fail "старый отчёт выдан за сбой прошлой загрузки"
[[ $(metric boot_kernel_failed) == 1 ]] || fail "непогашенный отчёт: boot_kernel_failed=$(metric boot_kernel_failed)"
echo "ok   непогашенный отчёт: следующая загрузка называет время сбоя и не выдаёт его за новый"

# Паника на другом ядре (сборка ap-panic-test, два ядра): диск обслуживает
# CPU 0, отчёт он пишет по NMI от упавшего ядра. Свой чистый том: на прежнем
# после сбоев выше счётчик загрузок держит режим восстановления, программа не
# стартует и заданий на другом ядре нет.
kill $qemu
wait $qemu 2>/dev/null || true
cp "$log" "$log.boot3"
rm -f "$data.ap"
truncate -s 256M "$data.ap"
export DATA_DISK=$data.ap
export FEATURES=ap-panic-test SMP=2
start_server volume-ap
unset FEATURES SMP
for ((i = 0; i < 90; i++)); do
    kill -0 $qemu 2>/dev/null || break
    # Работа программе: задания на другом ядре.
    curl --silent --max-time 2 "$app/" >/dev/null 2>&1 || true
    sleep 1
done
kill -0 $qemu 2>/dev/null && fail "паника на другом ядре не сбросила машину за 90 с"
log_has "ap-panic-test: deliberate kernel panic on CPU [1-9]" || fail "нет паники на другом ядре: $(tail -3 "$log")"
log_has "crash report saved on the data volume" || fail "отчёт о панике на другом ядре не записан: $(tail -3 "$log")"
cp "$log" "$log.ap"
start_server volume
wait_log "boot: WARNING: the previous boot ended with a kernel failure .*ap-panic-test" 30 ||
    fail "в отчёте прошлой загрузки нет паники другого ядра: $(grep -a 'boot\|crash' "$log" | tail -3)"
echo "ok   паника на другом ядре: отчёт записал CPU 0 по NMI, после загрузки он в логе"
export DATA_DISK=$data

no_panic "$log" "$log.boot1" "$log.boot2" "$log.boot3" || fail "ошибка в логе ядра"
true

# Метки времени файлов: на том пишутся после подтверждения загрузки (до него —
# прежняя раскладка, её прочтёт и прежний образ) и переживают сброс машины.
kill $qemu 2>/dev/null || true
wait $qemu 2>/dev/null || true
rm -f "$data.times"
truncate -s 256M "$data.times"
export DATA_DISK=$data.times FEATURES=short-trial
boot
get "/file?name=old.txt&data=x" >/dev/null || fail "файл для меток"
get "/fs?op=mkdir&a=/data/dir" >/dev/null || fail "каталог для меток"
for path in /data/old.txt /data/dir; do
    out=$(get "/fs?op=utimes&a=$path&b=1000000000") || fail "utimes $path: $out"
    [[ $out == ok ]] || fail "utimes $path: $out"
    out=$(get "/fs?op=mtime&a=$path")
    [[ $out == 1000000000000 ]] || fail "mtime $path: $out"
done
wait_log "boot: boot confirmed" 120 || fail "загрузка не подтверждена: $(grep -a 'boot:' "$log" | tail -3)"
fresh=$(date +%s)
get "/file?name=new.txt&data=y" >/dev/null || fail "файл после подтверждения"
kill -9 $qemu
wait $qemu 2>/dev/null || true
boot
for path in /data/old.txt /data/dir; do
    out=$(get "/fs?op=mtime&a=$path")
    [[ $out == 1000000000000 ]] || fail "mtime $path после сброса: $out"
done
out=$(get "/fs?op=mtime&a=/data/new.txt")
awk -v a="$out" -v b="$fresh" 'BEGIN { d = a / 1000 - b; exit !(d > -60 && d < 60) }' || fail "mtime new.txt после сброса: $out, записан в $fresh"
unset FEATURES
echo "ok   метки времени файлов и каталога пережили сброс машины"
