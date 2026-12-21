#!/usr/bin/env bash
# Ключи Secure Boot владельца.
#   tools/secure-boot-keys.sh [КАТАЛОГ]   по умолчанию ~/.config/wsos/secure-boot
#   OVMF_VARS  шаблон переменных OVMF; с ним и с virt-fw-vars (пакет
#              python3-virt-firmware) рядом появляется ovmf-vars.fd с этими
#              ключами, а без шаблона — только aws-uefi-data для AWS
#
# PK — владелец машины, KEK — кто меняет db и dbx, db — чем подписан
# загрузчик. Образ подписывает tools/build.sh с SECURE_BOOT=КАТАЛОГ, ему
# нужны только db.key и db.crt; PK.key и KEK.key держать офлайн.
set -euo pipefail

dir=${1:-${XDG_CONFIG_HOME:-$HOME/.config}/wsos/secure-boot}
command -v openssl >/dev/null || { echo "нужен openssl" >&2; exit 2; }
for name in PK KEK db; do
    [[ ! -e $dir/$name.key ]] || { echo "$dir/$name.key уже есть: ключи не перезаписываются" >&2; exit 1; }
done
umask 077
mkdir -p "$dir"
for name in PK KEK db; do
    openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 3650 -subj "/CN=WS-OS Secure Boot $name" \
        -keyout "$dir/$name.key" -out "$dir/$name.crt" 2>/dev/null
    # Такой вид сертификата ждут прошивки и Google Cloud.
    openssl x509 -in "$dir/$name.crt" -outform DER -out "$dir/$name.der"
done
owner=$(cat /proc/sys/kernel/random/uuid)
echo "$owner" >"$dir/owner.guid"
if command -v virt-fw-vars >/dev/null; then
    keys=(--set-pk "$owner" "$dir/PK.crt" --add-kek "$owner" "$dir/KEK.crt" --add-db "$owner" "$dir/db.crt" --sb)
    if [[ -n ${OVMF_VARS:-} ]]; then
        virt-fw-vars -i "$OVMF_VARS" "${keys[@]}" -o "$dir/ovmf-vars.fd" 2>/dev/null
    fi
    virt-fw-vars "${keys[@]}" --output-aws "$dir/aws-uefi-data" 2>/dev/null ||
        echo "aws-uefi-data не сделан: эта версия virt-fw-vars требует шаблон" >&2
fi
echo "ключи: $dir"
