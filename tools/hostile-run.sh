#!/usr/bin/env bash
# Запускает готовые образы с программой hostile (собирает tools/hetzner.sh
# kvm-test) в QEMU и проверяет, что ядро пережило каждый сценарий. Не зависит
# от репозитория: копируется в rescue-систему Hetzner вместе с образами, чтобы
# проверить сценарии на настоящем процессоре (KVM), где #SS и #GP на iretq
# приходят в ядро, а не в кольцо 3, как в QEMU без KVM.
#   hostile-run.sh КАТАЛОГ   в каталоге — hostile*.img (FIRMWARE=bios)
# Без /dev/kvm запускается в TCG и сообщает об этом. На KVM ожидается
# hostile-rsp — «exception 12» (#SS), в TCG — «exception 14».
set -uo pipefail
dir=${1:?каталог с образами}
accel=tcg
[[ ${WSOS_QEMU_ACCEL:-auto} != tcg && -w /dev/kvm ]] && accel=kvm
echo "== ускорение: $accel ($(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ //'))"
port=18480
failed=0
for img in "$dir"/hostile*.img; do
    name=$(basename "$img" .img)
    log=$dir/$name.log
    : >"$log"
    qemu-system-x86_64 -machine q35 -accel "$accel" -m 256M -smp 1 -display none -no-reboot \
        -drive format=raw,file="$img",snapshot=on \
        -netdev user,id=n0,hostfwd=tcp:127.0.0.1:$port-10.0.2.15:8080 \
        -device virtio-rng-pci -device virtio-net-pci,netdev=n0 \
        -serial file:"$log" 2>/dev/null &
    qemu=$!
    result="FAIL $name: программа не завершилась за 120 с"
    for ((i = 0; i < 120; i++)); do
        if grep -aq "EXCEPTION\|panicked" "$log"; then
            result="FAIL $name: ядро остановлено: $(grep -a -m1 'EXCEPTION\|panicked' "$log")"
            break
        fi
        if grep -aq "$name\[[0-9]*\]: exited" "$log"; then
            sleep 1
            if curl --silent --fail --max-time 5 "http://127.0.0.1:$port/healthz" >/dev/null; then
                result="ok   $name: $(grep -a -m1 "$name\[[0-9]*\]: \(killed\|exited\)" "$log" | sed 's/^\[ *[0-9]*\] user: //')"
            else
                result="FAIL $name: /healthz не отвечает после завершения программы"
            fi
            break
        fi
        sleep 1
    done
    grep -aq "$name\[[0-9]*\]: FAIL" "$log" && result="FAIL $(grep -a -m1 "$name\[[0-9]*\]: FAIL" "$log")"
    echo "$result"
    [[ $result == ok* ]] || failed=1
    kill $qemu 2>/dev/null; wait $qemu 2>/dev/null
done
exit $failed
