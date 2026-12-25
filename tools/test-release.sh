#!/usr/bin/env bash
# Автоматическая проверка этапа 6 в QEMU: освобождение ресурсов.
# Оборванные и повторные скачивания, клиент, переставший читать (сброс сторожем
# записи, conn_slow),
# недописанные заголовки и простаивающие соединения сверх числа слотов
# (тайм-аут заголовков). В конце счётчики возвращаются к исходному уровню.
#   WSOS_URL  проверить уже запущенный сервер вместо QEMU, например ВМ VirtualBox
#             из Linux-гостя той же сети NAT: WSOS_URL=http://10.0.2.2:8080
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/qemu-server.sh
if [[ -n ${WSOS_URL:-} ]]; then
    url=$WSOS_URL
    test_name=release
    log="(лог COM1 сервера)"
    qemu=
else
    start_server release
fi
host_port=${url#http://}
host=${host_port%%:*}
port=${host_port##*:}
tmp=$(mktemp -d)
trap '[[ -n $qemu ]] && kill $qemu 2>/dev/null || true; jobs -p | xargs -r kill 2>/dev/null || true; rm -rf "$tmp"' EXIT

# Лимиты из kernel/src/config.rs.
config_value() { awk -v name="$1:" '$3 == name { gsub(";", ""); print $NF }' kernel/src/config.rs; }
slots=$(config_value MAX_CONNECTIONS)
backlog=$(config_value ACCEPT_BACKLOG)
# Буферы слота (BUFFERS_PER_CONNECTION): приём, отправка (значение по
# умолчанию, без WSOS_TCP_TX_KIB) и HTTP, КиБ.
buffer_kib() { awk -v name="$1:" '$3 == name && /= [0-9]+ \* 1024;/ { print $(NF-2); exit }
    $3 == name && /match/ { m = 1 } m && /None =>/ { print $3; exit }' kernel/src/config.rs; }
per_conn=$(( ($(buffer_kib TCP_RX_BUFFER) + $(buffer_kib TCP_TX_BUFFER) + $(buffer_kib HTTP_BUFFER)) * 1024 ))
write_timeout=$(( $(config_value WRITE_PROGRESS_TIMEOUT_MS | tr -d _) / 1000 ))
clients() { python3 -I tools/clients.py "$1" "$host" "$port" "${@:2}"; }

# Снимок счётчиков; запрос /metrics сам занимает одно соединение.
snapshot() { curl --silent --fail --max-time 5 "$url/metrics" >"$tmp/$1"; }
value() { awk -v name="$2" '$1 == name { print $2 }' "$tmp/$1"; }
# Нижняя точка кучи. heap_used ходит пилой примерно в 20 КиБ с периодом около
# 125 соединений: часть памяти возвращается порциями. Низ пилы постоянен, и
# утечка его поднимает; два случайных снимка отличались бы и без неё.
heap_floor() {
    local i j low= now
    for ((i = 0; i < 40; i++)); do
        for ((j = 0; j < 5; j++)); do curl --silent --max-time 5 --output /dev/null "$url/healthz" || true; done
        snapshot floor
        now=$(value floor heap_used)
        [[ -n $low ]] && ((now >= low)) || low=$now
    done
    echo "$low"
}

curl --silent --fail --max-time 5 --output /dev/null "$url/healthz" || fail "/healthz"
# Прогрев: первая полная загрузка пула один раз растит очереди и таблицы ядра
# (около 3 КиБ), дальше куча возвращается к тому же числу. Рост — от прогретой.
clients idle $((slots + backlog + 4)) 12 &
idle=$!
clients partial 7
wait $idle
# Исходный снимок — когда активно только соединение самого снимка: предыдущее
# соединение (/healthz) ещё до 2 с ждёт FIN клиента (CLOSE_LINGER_MS).
for ((i = 0; i < 10; i++)); do
    snapshot before
    [[ $(value before conn_active) == 1 ]] && break
    sleep 1
done
((i < 10)) || fail "открыты посторонние соединения: $(value before conn_active)"
heap_before=$(heap_floor)
spare_before=$(value before tx_buffers_spare)

# 0. Молчащие соединения не уступают место, пока есть свободные обработчики,
# сколько бы новых ни приходило: иначе недописанный запрос обрывался бы сразу.
clients idle 4 4 &
idle=$!
sleep 0.5
for ((i = 0; i < 200; i++)); do
    kill -0 $idle 2>/dev/null || break
    curl --silent --max-time 5 --output /dev/null "$url/healthz" || true
done
wait $idle
snapshot quiet
[[ $(value quiet conn_evicted) == "$(value before conn_evicted)" ]] ||
    fail "молчащие соединения вытеснены при свободных обработчиках: $(value before conn_evicted) → $(value quiet conn_evicted)"
echo "ok   release: молчащие соединения не вытесняются, пока есть свободные обработчики"

# 1. Клиент перестаёт читать посреди файла: сработает тайм-аут записи.
clients stall /BIG.BIN $((write_timeout + 10)) &
stall=$!
# 2. Недописанные заголовки: тайм-аут чтения заголовков.
clients partial 10 &
partial=$!
sleep 1

# 3. Оборванные скачивания файла и потока, затем полное скачивание.
for i in 1 2 3 4 5; do
    curl --silent --limit-rate 256K --max-time 1 --output /dev/null "$url/BIG.BIN" || true
    curl --silent --limit-rate 256K --max-time 1 --output /dev/null "$url/test/stream" || true
done
curl --silent --fail --max-time 120 --output "$tmp/big" "$url/BIG.BIN" || fail "повторное скачивание BIG.BIN"
cmp -s "$tmp/big" out/gen/BIG.BIN || fail "BIG.BIN после оборванных скачиваний не совпадает"
echo "ok   release: 10 оборванных скачиваний, повторное скачивание совпадает"

wait $partial
# 4. Простаивающие соединения сверх числа слотов встают в очередь: /healthz
# ждёт свободный обработчик без повторов. Слоты освобождаются по тайм-ауту
# заголовков (5 с) и ожиданию FIN (2 с). Клиенты держат соединения дольше,
# чтобы сервер закрыл их сам.
clients idle $((slots + 4)) 25 &
idle=$!
sleep 3
start=$(date +%s%N)
curl --silent --fail --max-time 20 --output /dev/null "$url/healthz" ||
    fail "/healthz не дождался обработчика в очереди"
waited=$(( ($(date +%s%N) - start) / 1000000 ))
echo "ok   release: при занятых слотах /healthz ждал в очереди $waited мс"
wait $idle

# 5. Соединения сверх всего пула (слоты + очередь) сбрасываются, а сервер
# после тайм-аутов снова отвечает.
clients idle $((slots + backlog + 4)) 25 &
idle=$!
sleep 3
start=$(date +%s%N)
curl --silent --fail --max-time 2 --retry 30 --retry-delay 1 --retry-all-errors \
    --output /dev/null "$url/healthz" 2>/dev/null || fail "/healthz так и не ответил при заполненном пуле"
waited=$(( ($(date +%s%N) - start) / 1000000 ))
echo "ok   release: при заполненном пуле /healthz ответил через $waited мс (с повторами)"
wait $idle

echo "     ждём тайм-аут записи у остановившегося клиента ($write_timeout с)"
wait $stall
sleep 2
snapshot after

for name in conn_active res_open buf_bytes; do
    [[ $(value after $name) == "$(value before $name)" ]] ||
        fail "$name: было $(value before $name), стало $(value after $name)"
done
timeouts=$(( $(value after conn_timeout) - $(value quiet conn_timeout) ))
slow=$(( $(value after conn_slow) - $(value before conn_slow) ))
# Недописанный запрос — тайм-аут заголовков (conn_timeout). Простой без единого
# байта picoserve завершает без ошибки. Остановившегося читателя сбрасывает
# сторож ядра: очередь отправки не уменьшилась за SEND_STALL_MS
# (net/tcp.rs, wait_progress) — conn_slow; тайм-аут записи picoserve той же
# длины до него не доходит.
((timeouts >= 1)) || fail "тайм-аутов заголовков $timeouts, ожидался хотя бы 1"
((slow >= 1)) || fail "conn_slow +$slow: остановившийся читатель не сброшен"
queue_peak=$(value after conn_queue_peak)
((queue_peak >= 4)) || fail "conn_queue_peak=$queue_peak, очередь не использовалась"
[[ $(value after conn_queued) == 0 ]] || fail "conn_queued=$(value after conn_queued) в конце"
peak=$(value after buf_bytes_peak)
((peak <= slots * per_conn)) || fail "buf_bytes_peak=$peak больше $slots × $per_conn"
heap_after=$(heap_floor)
# Возвращённые буферы отправки остаются в запасе (net/txbuf.rs, до 1/32
# кучи) для следующих ответов — это кэш, а не утечка; здесь все они от
# служебного порта.
spare=$(( $(value after tx_buffers_spare) - spare_before ))
heap_delta=$((heap_after - heap_before - spare * $(buffer_kib TCP_TX_BUFFER) * 1024))
# Небольшая разница — длина строк самого ответа /metrics, шаг пилы и таблицы,
# которые дорастают один раз: за пять повторов этой нагрузки куча прибавила
# 7 КиБ и остановилась. Утечка в 17 байт на соединение уже заметна.
((heap_delta >= -8192 && heap_delta <= 8192)) ||
    fail "heap_used: было $heap_before, стало $heap_after (в запасе буферов отправки +$spare)"
echo "ok   release: conn_active, res_open, buf_bytes вернулись к исходным, тайм-аутов $timeouts, conn_slow +$slow," \
    "conn_queue_peak=$queue_peak, buf_bytes_peak=$peak из $((slots * per_conn)), heap_used $heap_before → $heap_after," \
    "heap_peak=$(value after heap_peak)"
