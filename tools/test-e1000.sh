#!/usr/bin/env bash
# Драйвер Intel (kernel/src/net/intel.rs, фича drv-e1000) в QEMU: машина с
# картой e1000 (82540EM), e1000e (82574L) и igb (82576) вместо virtio-net.
# Для каждой: ядро находит карту, читает MAC, поднимает канал, получает
# адрес по DHCP и отвечает по HTTP; 300 запросов подряд проходят кольца
# приёма и отправки (512 дескрипторов) по нескольку раз, а все ответы
# одинаковые. У e1000e и igb кадр ещё и будит спящее CPU 0.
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
