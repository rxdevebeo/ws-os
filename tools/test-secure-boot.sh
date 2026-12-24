#!/usr/bin/env bash
# Secure Boot со своими ключами в QEMU (OVMF, kernel и ramdisk сверяет
# загрузчик: vendor/bootloader/uefi/src/verify.rs):
#   1. подписанный образ загружается, ядро знает, что его проверили;
#   2. с изменённым загрузчиком, ядром или ramdisk, с чужим boot.json, без
#      ramdisk и без подписи — не загружается;
#   3. без Secure Boot тот же образ загружается, ядро об этом говорит.
#
# Нужны openssl, sbsign (пакет sbsigntool), virt-fw-vars (python3-virt-firmware),
# mtools и OVMF с Secure Boot (ovmf); каталог прошивок — OVMF_DIR.
set -euo pipefail
cd "$(dirname "$0")/.."

TIMEOUT=${TIMEOUT:-180}
OVMF_DIR=${OVMF_DIR:-/usr/share/OVMF}
fail() { echo "FAIL secure-boot: $1" >&2; exit 1; }
for tool in openssl sbsign virt-fw-vars mcopy mdel; do
    command -v $tool >/dev/null || { echo "skip secure-boot: нет $tool"; exit 0; }
done
[[ -r $OVMF_DIR/OVMF_CODE_4M.secboot.fd ]] || { echo "skip secure-boot: нет $OVMF_DIR/OVMF_CODE_4M.secboot.fd"; exit 0; }

keys=$(mktemp -d)
qemu=
trap '[[ -z $qemu ]] || kill $qemu 2>/dev/null || true; rm -rf "$keys"' EXIT
OVMF_VARS=$OVMF_DIR/OVMF_VARS_4M.fd tools/secure-boot-keys.sh "$keys/sb" >/dev/null || fail "ключи не созданы"
[[ -s $keys/sb/ovmf-vars.fd ]] || fail "нет переменных прошивки с ключами"

tools/content.sh >/dev/null
good=out/test-secure-boot.img
FIRMWARE=uefi FEATURES=qemu-exit RAMDISK=out/content.img SECURE_BOOT=$keys/sb OUT=$good tools/build.sh >/dev/null || fail "сборка образа не удалась"

# Начало раздела EFI, байт: первая запись таблицы GPT.
offset=$(python3 -I -c 'import struct,sys
f=open(sys.argv[1],"rb"); f.seek(2*512+32); print(struct.unpack("<Q",f.read(8))[0]*512)' "$good")

# changed ИМЯ ФАЙЛ — копия образа с одним изменённым байтом в середине файла
changed() {
    cp "$good" "out/test-sb-$1.img"
    mcopy -i "$good@@$offset" "::$2" "$keys/file" || fail "в образе нет $2"
    python3 -I -c 'import sys
d=bytearray(open(sys.argv[1],"rb").read()); d[len(d)//2]^=1; open(sys.argv[1],"wb").write(d)' "$keys/file"
    mcopy -o -i "out/test-sb-$1.img@@$offset" "$keys/file" "::$2"
    rm -f "$keys/file"
}

# boot ИМЯ ОБРАЗ ПЕРЕМЕННЫЕ ОЖИДАНИЕ — грузит до строки ОЖИДАНИЕ; выход 1 —
# вместо неё запустилось ядро или вышло время
boot() {
    local log=out/test-secure-boot-$1.log code=1
    : >"$log" # не принять прошлый лог за нынешний
    MEMORY=1G FIRMWARE=uefi MACHINE=q35,smm=on OVMF=$OVMF_DIR/OVMF_CODE_4M.secboot.fd OVMF_VARS=$3 IMG=$2 \
        tools/qemu.sh -global driver=cfi.pflash01,property=secure,value=on </dev/null >"$log" 2>&1 &
    qemu=$!
    for ((i = 0; i < TIMEOUT; i++)); do
        if grep -aqE "$4" "$log"; then code=0; break; fi
        kill -0 $qemu 2>/dev/null || { sleep 1; grep -aqE "$4" "$log" && code=0; break; }
        sleep 1
    done
    # Отказ должен быть отказом: ядро не запускается и после сообщения.
    [[ $4 == *stage* ]] || sleep 8
    kill $qemu 2>/dev/null || true
    wait $qemu 2>/dev/null || true
    qemu=
    return $code
}
refused() {
    boot "$1" "$2" "$keys/sb/ovmf-vars.fd" "$3" || fail "$1: нет отказа «$3», лог: out/test-secure-boot-$1.log"
    ! grep -aq "kernel_main: WS-OS" "out/test-secure-boot-$1.log" || fail "$1: ядро запустилось"
    echo "ok   secure-boot: $1 — не загружается"
}

boot good "$good" "$keys/sb/ovmf-vars.fd" "stage 1 complete" || fail "подписанный образ не загрузился, лог: out/test-secure-boot-good.log"
grep -aq "secure boot: on" out/test-secure-boot-good.log || fail "ядро не знает о проверке"
echo "ok   secure-boot: подписанный образ загружается"

denied="Access Denied|Security Violation"
changed loader efi/boot/bootx64.efi
refused loader out/test-sb-loader.img "$denied"
changed kernel kernel-x86_64
refused kernel out/test-sb-kernel.img "kernel-x86_64 is not the file"
changed ramdisk ramdisk
refused ramdisk out/test-sb-ramdisk.img "ramdisk is not the file"
cp "$good" out/test-sb-config.img
echo '{"log_level":"Trace"}' >"$keys/boot.json"
mcopy -i "out/test-sb-config.img@@$offset" "$keys/boot.json" ::boot.json
refused config out/test-sb-config.img "boot.json is not the file"
cp "$good" out/test-sb-missing.img
mdel -i "out/test-sb-missing.img@@$offset" ::ramdisk
refused missing out/test-sb-missing.img "ramdisk is not the file"
FIRMWARE=uefi FEATURES=qemu-exit RAMDISK=out/content.img OUT=out/test-sb-unsigned.img tools/build.sh >/dev/null || fail "сборка неподписанного образа не удалась"
refused unsigned out/test-sb-unsigned.img "$denied"

boot off "$good" "$OVMF_DIR/OVMF_VARS_4M.fd" "stage 1 complete" || fail "без Secure Boot образ не загрузился"
grep -aq "secure boot: off" out/test-secure-boot-off.log || fail "ядро не говорит, что проверки не было"
echo "ok   secure-boot: без Secure Boot загружается и говорит об этом"
rm -f out/test-sb-*.img
