#!/usr/bin/env bash
# Загрузочный ISO (tools/iso.py) в QEMU: машина в UEFI (OVMF) без диска
# загружает WS-OS с CD-ROM, сайт берётся из ramdisk (диск контента
# out/content.img), сервер отдаёт его страницу.
#   OVMF  прошивка UEFI; по умолчанию /usr/share/ovmf/OVMF.fd или
#         ~/.cache/wsos/ovmf-deb/root/usr/share/ovmf/OVMF.fd (пакет ovmf,
#         распакованный `apt-get download ovmf && dpkg-deb -x`)
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
source tools/qemu-server.sh
export TIMEOUT=${TIMEOUT:-180}
trap 'kill ${qemu:-} 2>/dev/null || true; wait ${qemu:-} 2>/dev/null || true' EXIT

ovmf=${OVMF:-}
for f in /usr/share/ovmf/OVMF.fd "$HOME/.cache/wsos/ovmf-deb/root/usr/share/ovmf/OVMF.fd"; do
    [[ -z $ovmf && -f $f ]] && ovmf=$f
done

[[ -n $ovmf ]] || { echo "skip ISO: нет OVMF (см. заголовок)"; exit 0; }
tools/content.sh >/dev/null
FIRMWARE=uefi OUT=out/test-iso-uefi.img RAMDISK=out/content.img WSOS_TEST_ROUTES=1 tools/build.sh >/dev/null
python3 -I tools/iso.py out/test-iso.iso --uefi out/test-iso-uefi.img

# Образ — только CD-ROM (ide-cd на AHCI q35), диска нет.
boot_iso() {
    local name=$1; shift
    test_name=$name
    log=out/test-$name.log
    : >"$log" # не принять прошлый лог за нынешний
    qemu-system-x86_64 -machine q35 -m 512M -display none -no-reboot "$@" \
        -drive if=none,id=cd,media=cdrom,readonly=on,file=out/test-iso.iso -device ide-cd,drive=cd,bus=ide.0,bootindex=0 \
        -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$HOST_PORT-10.0.2.15:8080" -device virtio-net-pci,netdev=n0 \
        -serial stdio </dev/null >"$log" 2>&1 &
    qemu=$!
    for ((i = 0; i < TIMEOUT; i++)); do
        grep -aq "http: listening" "$log" && break
        kill -0 $qemu 2>/dev/null || fail "QEMU завершился"
        sleep 1
    done
    log_has "http: listening" || fail "сервер не запустился за $TIMEOUT с"
    log_has "site: ramdisk" || fail "ramdisk не загружен: $(grep -a 'amdisk\|site:' "$log" | head -3)"
    grep -qi "<html" <<<"$(curl --silent --fail --max-time 10 "$url/")" || fail "страница сайта из ramdisk"
    kill $qemu; wait $qemu 2>/dev/null || true
}

boot_iso iso-uefi -bios "$ovmf"
echo "ok   ISO в UEFI: WS-OS загрузилась с CD-ROM, сайт из ramdisk отдаётся"
