#!/usr/bin/env bash
# Проверка защиты в QEMU без NAT (tools/netlab.py): ping с ограничением частоты,
# лимит соединений и запросов на IP, тайм-аут полуоткрытых соединений,
# сброс медленного читателя. Клиенты видны гостю со своими адресами.
# Два прогона: подсеть /24 без DHCP (статический адрес; UEFI, q35, сайт с AHCI)
# и сервер как у Hetzner Cloud: DHCP, адрес /32, шлюз вне подсети, клиенты через
# шлюз; BIOS, устройства как у сервера (MACHINE=hetzner в tools/qemu.sh), сайт
# из ramdisk. Загрузка ramdisk через BIOS без KVM — около 100 с.
#   tools/test-guard.sh [lan|hetzner]   по умолчанию оба
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/log.sh
# Метрики стенд читает по HTTP: при PROFILE=release маршрута сам по себе нет.
export WSOS_TEST_ROUTES=1
LAB_PORT=${LAB_PORT:-$((${HOST_PORT:-19040} + 60))}
QEMU_PORT=${QEMU_PORT:-$((LAB_PORT + 1))}
export NETDEV="dgram,id=n0,local.type=inet,local.host=127.0.0.1,local.port=$QEMU_PORT,remote.type=inet,remote.host=127.0.0.1,remote.port=$LAB_PORT"
qemu=
trap '[[ -n $qemu ]] && kill $qemu 2>/dev/null || true' EXIT
status=0
for mode in ${1:-lan hetzner}; do
    log=out/test-guard-$mode.log
    img=out/test-guard-$mode.img
    case $mode in
        lan) env=(FIRMWARE=uefi MACHINE=q35 RAMDISK= WSOS_TRUST_GATEWAY=0) ;;
        hetzner) env=(FIRMWARE=bios MACHINE=hetzner RAMDISK=out/content.img WSOS_TRUST_GATEWAY=0) ;;
    esac
    env "${env[@]}" OUT=$img tools/build.sh >/dev/null || { echo "FAIL guard ($mode): сборка образа"; exit 1; }
    : >"$log" # не принять прошлый лог за нынешний
    env "${env[@]}" IMG=$img tools/qemu.sh </dev/null >"$log" 2>&1 &
    qemu=$!
    # Стенд стартует вместе с гостем: он же раздаёт DHCP при загрузке.
    python3 -I tools/netlab.py guard "$mode" "$LAB_PORT" "$QEMU_PORT" || { echo "     лог: $log"; status=1; }
    case $mode in
        lan) expect="net: static: ip 10.0.2.15/24, gateway 10.0.2.2" ;;
        hetzner) expect="net: dhcp: ip 203.0.113.10/32, gateway 172.31.1.1" ;;
    esac
    if grep -q "$expect" "$log"; then
        echo "ok   guard ($mode): адрес при загрузке: ${expect#net: }"
    else
        echo "FAIL guard ($mode): в логе нет «$expect»: $log"; status=1
    fi
    if ! log_lacks "EXCEPTION\|panic"; then echo "FAIL guard ($mode): ошибка в логе ядра: $log"; status=1; fi
    kill $qemu 2>/dev/null; wait $qemu 2>/dev/null || true
    qemu=
done
exit $status
