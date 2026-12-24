#!/usr/bin/env bash
# Измеряемая загрузка в QEMU с TPM 2.0 (swtpm): kernel/src/tpm.rs и загрузчик
# (vendor/bootloader/uefi/src/measure.rs).
#   1. через FIFO (TIS) и через CRB: PCR 9 — тот, что посчитал tools/pcr.py;
#   2. изменённый ramdisk — другой PCR 9;
#   3. с BIOS ядро видит TPM, но PCR 9 не измерен;
#   4. без TPM машина загружается.
# Сначала — тесты крейта wsos-tpm (сессии, Seal, Unseal) на том же swtpm.
# PCR 11 (ядро выпуска) проверяет tools/test-kernel-release.sh.
#
# Нужны swtpm, mtools и OVMF (ovmf), переменные OVMF и OVMF_VARS — как у
# tools/qemu.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
TIMEOUT=${TIMEOUT:-180}
for tool in swtpm mcopy; do
    command -v $tool >/dev/null || { echo "skip tpm: нет $tool"; exit 0; }
done
source tools/env.sh
source tools/swtpm.sh
source tools/log.sh
mkdir -p out
work=$(mktemp -d out/test-tpm.XXXXXX)
qemu=
trap '[[ -z $qemu ]] || kill $qemu 2>/dev/null || true; stop_tpm' EXIT
fail() { echo "FAIL tpm: $1" >&2; exit 1; }

SWTPM=$(command -v swtpm) cargo test -q -p wsos-tpm --target-dir "$WSOS_TARGET_DIR/host" >"$work/crate.txt" 2>&1 ||
    { tail -30 "$work/crate.txt" >&2; fail "тесты wsos-tpm"; }
echo "ok   крейт wsos-tpm на swtpm"

# Маленький ramdisk: каталог с одним файлом вместо диска контента.
head -c 300000 /dev/urandom >"$work/ramdisk"
for fw in uefi bios; do
    FIRMWARE=$fw FEATURES=qemu-exit RAMDISK=$work/ramdisk OUT=$work/$fw.img tools/build.sh >"$work/build-$fw.txt" 2>&1 ||
        { tail -20 "$work/build-$fw.txt" >&2; fail "сборка образа $fw"; }
done

boot() { # boot ИМЯ ПРОШИВКА ОБРАЗ — до конца первого этапа, лог в $log
    log=$work/$1.log
    MEMORY=512M FIRMWARE=$2 IMG=$3 DISK= timeout "$TIMEOUT" tools/qemu.sh </dev/null >"$log" 2>&1 &
    qemu=$!
    wait $qemu || true
    qemu=
    log_has "stage 1 complete" || fail "$1: не загрузился, лог: $log"
}
# Строка «PCR N значение …» из лога ядра
pcr() { grep -aoE "tpm: PCR $1 [0-9a-f]{64}" "$log" | awk '{ print $4 }'; }

expected=$(tools/pcr.py "$work/uefi.img") || fail "tools/pcr.py: $expected"
start_tpm "$work/state" || fail "swtpm не запустился: $(cat "$work/state/log")"
for device in tpm-tis tpm-crb; do
    TPM_DEVICE=$device boot $device uefi "$work/uefi.img"
    [[ $(pcr 9) == "$expected" ]] || fail "$device: PCR 9 $(pcr 9), а не $expected: $(grep -a 'tpm: ' "$log")"
    [[ $(pcr 4) =~ [1-9a-f] ]] || fail "$device: прошивка не измерила загрузчик"
    [[ $(pcr 11) =~ ^0{64}$ ]] || fail "$device: PCR 11 без ядра выпуска: $(pcr 11)"
    echo "ok   $device: PCR 9 — тот, что посчитан по образу"
done

offset=$(python3 -I -c 'import struct,sys
f=open(sys.argv[1],"rb"); f.seek(2*512+32); print(struct.unpack("<Q",f.read(8))[0]*512)' "$work/uefi.img")
cp "$work/uefi.img" "$work/changed.img"
printf '\x01' | dd of="$work/ramdisk" bs=1 seek=150000 conv=notrunc status=none
printf 'changed' | dd of="$work/ramdisk" bs=1 seek=150001 conv=notrunc status=none
mcopy -o -i "$work/changed.img@@$offset" "$work/ramdisk" ::ramdisk
boot changed uefi "$work/changed.img"
[[ -n $(pcr 9) && $(pcr 9) != "$expected" ]] || fail "изменённый ramdisk: PCR 9 $(pcr 9)"
[[ $(pcr 9) == "$(tools/pcr.py "$work/changed.img")" ]] || fail "PCR 9 изменённого образа"
echo "ok   изменённый ramdisk: другой PCR 9"

boot bios bios "$work/bios.img"
log_has "PCR 9 0* kernel and ramdisk of the image: not measured" || fail "BIOS: $(grep -a 'tpm: ' "$log")"
echo "ok   BIOS: TPM виден, загрузчик ничего не измерил"
stop_tpm

boot none uefi "$work/uefi.img"
log_lacks "tpm: " || fail "без TPM: $(grep -a 'tpm: ' "$log")"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
grep -aq "EXCEPTION\|panicked" "$work"/*.log && fail "ошибка в логе ядра"
echo "ok   tpm"
