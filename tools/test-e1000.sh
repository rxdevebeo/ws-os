#!/usr/bin/env bash
# Драйвер Intel (kernel/src/net/intel.rs, фича drv-e1000) в QEMU: машина с
# картой e1000 (82540EM), e1000e (82574L) и igb (82576) вместо virtio-net.
# Для каждой: ядро находит карту, читает MAC, поднимает канал, получает
# адрес по DHCP и отвечает по HTTP; 300 запросов подряд проходят кольца
# приёма и отправки (512 дескрипторов) по нескольку раз, а все ответы
# одинаковые. У e1000e и igb кадр ещё и будит спящее CPU 0.
# Дальше ядро со сборкой WSOS_INTEL_FAULT_TEST=1 каждые 15 с выключает карте
# отправку: через 5 с без отправленных кадров её сбрасывает драйвер, и
# ответы идут снова.
#   MODELS  модели через пробел, по умолчанию «e1000 e1000e igb»
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
source tools/qemu-server.sh
export TIMEOUT=${TIMEOUT:-180}
trap 'kill ${qemu:-} 2>/dev/null || true; wait ${qemu:-} 2>/dev/null || true' EXIT

declare -A model_name=([e1000]=82540EM [e1000e]=82574L [igb]=82576)
img=out/test-e1000.img
WSOS_TEST_ROUTES=1 WSOS_TRUST_GATEWAY=1 OUT=$img tools/build.sh >/dev/null

for nic in ${MODELS:-e1000 e1000e igb}; do
    NIC=$nic start_server "e1000-$nic" "$img"
    log_has "net: Intel ${model_name[$nic]}" || fail "карта не найдена: $(grep -a 'net:' "$log" | head -3)"
    log_has "Intel NIC: link up" || fail "нет канала"
    log_has "net: dhcp" || fail "нет адреса по DHCP: $(grep -a 'net:' "$log" | tail -3)"
    first=$(curl --silent --fail --max-time 10 "$url/" | sha256sum) || fail "GET / не ответил"
    for ((i = 0; i < 300; i++)); do
        got=$(curl --silent --fail --max-time 10 "$url/" | sha256sum) || fail "запрос $i не прошёл"
        [[ $got == "$first" ]] || fail "ответ $i отличается от первого"
    done
    [[ $nic == e1000 ]] || check_wakes MSI
    curl --silent --fail --max-time 10 "$url/healthz" >/dev/null || fail "/healthz"
    echo "ok   $nic (${model_name[$nic]}): DHCP, 300 одинаковых ответов"
    kill "$qemu" 2>/dev/null; wait "$qemu" 2>/dev/null || true
done

img=out/test-e1000-stop.img
WSOS_INTEL_FAULT_TEST=1 WSOS_TEST_ROUTES=1 WSOS_TRUST_GATEWAY=1 OUT=$img tools/build.sh >/dev/null
for nic in ${MODELS:-e1000 e1000e igb}; do
    NIC=$nic start_server "e1000-stop-$nic" "$img"
    first=$(curl --silent --fail --max-time 30 "$url/" | sha256sum) || fail "GET / не ответил"
    until=$((SECONDS + 90))
    while (($(grep -ac "Intel NIC: up again after" "$log") < 2)); do
        ((SECONDS < until)) || fail "$nic: карта не восстановилась: $(grep -a 'net:' "$log" | tail -5)"
        curl --silent --max-time 3 --output /dev/null "$url/" || true
    done
    log_has "Intel NIC: no frame sent for 5 s, resetting the card" || fail "$nic: нет причины сброса"
    got=$(curl --silent --fail --retry 5 --retry-all-errors --max-time 20 "$url/" | sha256sum) || fail "$nic: не отвечает после сброса"
    [[ $got == "$first" ]] || fail "$nic: другой ответ после сброса"
    log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
    echo "ok   $nic: зависшая отправка — сброс карты, дальше работает"
    kill "$qemu" 2>/dev/null; wait "$qemu" 2>/dev/null || true
done
