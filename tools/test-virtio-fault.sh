#!/usr/bin/env bash
# Испорченные завершения virtio-net (kernel/src/net/virtio_net.rs) в QEMU:
# ядро со сборкой WSOS_VIRTIO_FAULT_TEST=1 через 20 с после старта карты
# по кругу портит одно завершение — чужой номер буфера приёма, длина больше
# буфера, длина короче заголовка, чужой номер буфера отправки (раньше каждое
# из них роняло ядро), — и перестаёт отдавать отправленные кадры. Чужой номер
# и молчание дольше 5 с — сброс устройства и повторная
# инициализация, плохая длина — отброшенный кадр; ответы остаются верными.
set -euo pipefail
cd "$(dirname "$0")/.."
export WSOS_VIRTIO_FAULT_TEST=1
source tools/qemu-server.sh
start_server virtio-fault
# Сбои идут каждые 0,7 с и до конца теста: отдельный запрос /metrics может
# не уложиться в 5 с, поэтому — несколько попыток.
metric() {
    local v
    for _ in 1 2 3 4 5 6; do
        v=$(curl --silent --fail --max-time 5 "$url/metrics" | awk -v name="$1" '$1 == name { print $2 }') && [[ -n $v ]] && {
            echo "$v"
            return
        }
        sleep 1
    done
    fail "нет ответа /metrics" >&2
}
dma=$(metric virtio_dma_pages)
deadline=$((SECONDS + 90))
n=0 bad=0
while ((SECONDS < deadline)); do
    if curl --silent --fail --max-time 10 --output out/virtio-fault.bin "$url/BIG.BIN"; then
        cmp -s out/virtio-fault.bin out/gen/BIG.BIN || fail "BIG.BIN скачан с ошибкой"
        n=$((n + 1))
    else
        bad=$((bad + 1))
    fi
    kill -0 "$qemu" 2>/dev/null || fail "QEMU завершился"
done
rm -f out/virtio-fault.bin
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
resets=$(metric virtio_net_resets) recovered=$(metric virtio_net_recovered) lengths=$(metric rx_bad_length)
((resets >= 9 && recovered >= resets - 1)) || fail "сбросов $resets, восстановлений $recovered"
# Кольца живут в прежней памяти: непрерывные страницы не расходуются.
[[ $(metric virtio_dma_pages) == "$dma" ]] || fail "сбросы берут новые страницы DMA: $dma → $(metric virtio_dma_pages)"
((lengths >= 4)) || fail "rx_bad_length $lengths"
for what in "completion of an unknown receive buffer" "completion of an unknown transmit buffer" "no frame sent for 5 s"; do
    log_has "virtio-net: $what" || fail "не было случая: $what"
done
((n > 0)) || fail "ни одного целого ответа"
# Буферы не теряются: после серии сбросов сеть работает как прежде.
# Сбои ещё идут: брошенный запрос /metrics виден следующему как соединение, пока
# ядро его не закроет. Утечка от этого отличается тем, что счётчик не спадает.
for ((i = 0; i < 30; i++)); do
    active=$(metric conn_active)
    ((active > 1)) || break
    sleep 2
done
((active == 1)) || fail "conn_active $active и через минуту"
echo "ok   virtio-fault: сбросов $resets, восстановлений $recovered, отброшено по длине $lengths; BIG.BIN целиком $n раз, неудач $bad"
