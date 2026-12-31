#!/usr/bin/env bash
# Стенд Azure: WS-OS на машине Hyper-V второго поколения,
# сеть netvsc, диски storvsc, отчёт о готовности и ключи SSH из метаданных.
#
#   tools/azure.sh image          собрать образ (PLATFORM=azure, сайт в ramdisk), VHD,
#                                 загрузить в хранилище и сделать образ машины (out/azure/image)
#   tools/azure.sh run [РАЗМЕР]   машина (по умолчанию Standard_B1s) с диском данных 1 ГиБ;
#                                 ждать ответа /healthz, COM1 — в out/azure/console.log
#   tools/azure.sh check          /healthz, счётчики /metrics и вход по SSH
#   tools/azure.sh console        вывод COM1 (диагностика загрузки)
#   tools/azure.sh stop           штатная остановка через Hyper-V (az vm stop): ждать, что
#                                 машина выключится сама, без принудительного выключения
#   tools/azure.sh down           удалить группу ресурсов со всем, что в ней
#
# Карта MANA (kernel/src/net/mana.rs): AZURE_FAST_NET=true tools/azure.sh run Standard_D2s_v5;
# в логе — «mana: frames go through the card», в метриках — mana_active 1.
#
# Нужен Azure CLI (`az login`). Всё создаётся в группе AZURE_GROUP (по умолчанию wsos-test)
# в регионе AZURE_LOCATION (westeurope) и стоит денег, пока существует: после серии — down.
# Проверка восстановления сети — сборка с WSOS_NETVSC_FAULT_TEST=1: карта ломается каждые
# 30 с, а netvsc_resets и netvsc_recovered в /metrics растут вместе; со значением dead карта
# не поднимается, и машина перезагружается через WSOS_NIC_DOWN_S секунд.
# Пробной подписке B1s закрыта; 30 декабря 2026 прошло AZURE_LOCATION=swedencentral и
# `run Standard_B2ts_v2`. Доступные размеры: az vm list-skus -l РЕГИОН --size Standard_B --all.
# Машина — без Trusted Launch (Secure Boot не пустит неподписанный загрузчик).
# Ускоренная сеть — AZURE_FAST_NET=true; карту MANA Azure даёт и без неё. Порты HTTP и SSH открыты только для адреса этой
# машины. Сборка тестовая (WSOS_TEST_ROUTES=1, /metrics снаружи); ключ входа — одноразовый
# (out/azure/ssh_key), Azure отдаёт его машине через службу метаданных. Запускать из WSL
# или Linux.
set -euo pipefail
cd "$(dirname "$0")/.."

group=${AZURE_GROUP:-wsos-test}
location=${AZURE_LOCATION:-westeurope}
vm=wsos-vm
dir=out/azure
mkdir -p "$dir"
port=$(awk '/HTTP_PORT:/ { gsub(";", ""); print $NF }' kernel/src/config.rs)
command -v az >/dev/null || { echo "нет Azure CLI (az)" >&2; exit 1; }
# COM1 машины. Не `get-boot-log`: в azure-cli 2.94 он падает после первого куска журнала.
boot_log() {
    local url
    url=$(az vm boot-diagnostics get-boot-log-uris -g "$group" -n "$vm" \
        --query serialConsoleLogBlobUri -o tsv) || return
    # Ссылка с подписью — через stdin: аргументы команды видны всем процессам машины.
    printf 'url = "%s"\n' "$url" | curl --silent --fail --max-time 30 -K - | tr -d '\000'
}
ip() { [[ -f $dir/ip ]] || { echo "нет машины: tools/azure.sh run" >&2; exit 1; }; cat "$dir/ip"; }

case ${1:-} in
image)
    # `az group create` на существующей группе меняет её теги: чужая группа получила бы наш
    # тег, и `down` удалила бы её. Поэтому чужую не трогаем.
    if [[ $(az group exists -n "$group") == true ]]; then
        tagged=$(az group show -n "$group" --query "contains(keys(tags || \`{}\`), 'wsos-test')" -o tsv)
        [[ $tagged == true ]] || { echo "группа $group уже есть, и создана не этим скриптом" >&2; exit 1; }
    fi
    secrets=$(mktemp -d)
    trap 'rm -rf "$secrets"' EXIT
    mkdir -p "$secrets/audit"
    python3 -c 'import secrets; print(secrets.token_hex(32))' >"$secrets/audit/key"
    tools/content.sh >/dev/null
    img=$dir/wsos.img vhd=$dir/wsos.vhd
    # Ключи владельца в образ не попадают: ssh_keys манифеста берёт их из метаданных.
    env -u WSOS_SSH_DIR PLATFORM=azure WSOS_TEST_ROUTES=1 WSOS_TRUST_GATEWAY=0 PROFILE=release \
        FIRMWARE=uefi OUT=$img RAMDISK=out/content.img SECRETS=$secrets \
        MANIFEST=manifests/ssh-firstboot.toml tools/build.sh >/dev/null
    python3 -I tools/vhd.py "$vhd" --image "$img"
    az group create -n "$group" -l "$location" --tags wsos-test -o none
    if [[ ! -f $dir/storage ]]; then
        echo "wsos$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')" >"$dir/storage"
    fi
    storage=$(cat "$dir/storage")
    az storage account create -g "$group" -n "$storage" -l "$location" --sku Standard_LRS \
        --allow-blob-public-access false -o none
    key=$(az storage account keys list -g "$group" -n "$storage" --query '[0].value' -o tsv)
    # Ключ — через окружение: аргументы команды видны всем процессам машины.
    export AZURE_STORAGE_ACCOUNT=$storage AZURE_STORAGE_KEY=$key
    az storage container create -n vhds -o none
    name=wsos-$(date -u +%Y%m%d-%H%M%S)
    echo "VHD $vhd ($(du -h "$vhd" | cut -f1)) → $storage/vhds/$name.vhd"
    az storage blob upload -c vhds -n "$name.vhd" \
        -f "$vhd" --type page -o none
    az image create -g "$group" -n "$name" -l "$location" --os-type Linux --hyper-v-generation V2 \
        --source "https://$storage.blob.core.windows.net/vhds/$name.vhd" -o none
    echo "$name" | tee "$dir/image"
    ;;
run)
    size=${2:-Standard_B1s}
    [[ -f $dir/image ]] || { echo "нет образа: tools/azure.sh image" >&2; exit 1; }
    rm -f "$dir/ssh_key" "$dir/ssh_key.pub" "$dir/known_hosts"
    ssh-keygen -q -t ed25519 -N '' -C wsos-azure-test -f "$dir/ssh_key"
    me=$(curl --silent --fail --max-time 20 https://checkip.amazonaws.com | tr -d '\n')
    # Образ обобщённый: Azure передаёт ключ в метаданных и ждёт отчёта о
    # готовности; агента Azure в WS-OS нет (--enable-agent false).
    az vm create -g "$group" -n "$vm" -l "$location" --image "$(cat "$dir/image")" --size "$size" \
        --security-type Standard --enable-agent false --accelerated-networking "${AZURE_FAST_NET:-false}" \
        --admin-username wsos --ssh-key-values "$dir/ssh_key.pub" --data-disk-sizes-gb 1 \
        --public-ip-sku Standard --nsg-rule NONE --boot-diagnostics-storage "$(cat "$dir/storage")" \
        --tags wsos-test --query publicIpAddress -o tsv >"$dir/ip"
    az network nsg rule create -g "$group" --nsg-name "${vm}NSG" -n wsos-test --priority 900 \
        --source-address-prefixes "$me/32" --destination-port-ranges "$port" 22 --access Allow \
        --protocol Tcp -o none
    ip=$(ip)
    echo "машина $vm ($size) $ip; COM1 → $dir/console.log"
    for _ in $(seq 90); do
        if curl --silent --fail --max-time 3 "http://$ip:$port/healthz" >/dev/null; then
            echo "/healthz отвечает"
            boot_log >"$dir/console.log" || true
            grep -E "netvsc|storvsc|azure:|hyperv:|volume:" "$dir/console.log" | tail -20 || true
            exit 0
        fi
        sleep 10
    done
    echo "нет ответа /healthz за 15 минут; последний вывод COM1:" >&2
    boot_log | tail -40 >&2 || true
    exit 1
    ;;
check)
    ip=$(ip)
    curl --silent --fail --max-time 5 "http://$ip:$port/healthz"; echo
    curl --silent --fail --max-time 5 "http://$ip:$port/metrics" | grep -E "^(net_|netvsc_|conn_|req_)" || true
    timeout 60 ssh -F /dev/null -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$dir/known_hosts" \
        -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes -i "$dir/ssh_key" "wsos@$ip" keys </dev/null
    ;;
console)
    boot_log
    ;;
stop)
    ip >/dev/null
    # Без --skip-shutdown Azure просит гостя выключиться через службу Hyper-V.
    time az vm stop -g "$group" -n "$vm" -o none
    boot_log | grep -E "hyperv:|boot:" | tail -8 || true
    az vm deallocate -g "$group" -n "$vm" -o none
    ;;
down)
    # Группа удаляется целиком: только своя (тег ставит `image`) и после
    # подтверждения. AZURE_YES=1 — без вопроса, для сценариев.
    tagged=$(az group show -n "$group" --query "contains(keys(tags || \`{}\`), 'wsos-test')" -o tsv)
    [[ $tagged == true ]] || { echo "у группы $group нет тега wsos-test: не удаляю" >&2; exit 1; }
    az resource list -g "$group" --query '[].{name:name,type:type}' -o table
    if [[ ${AZURE_YES:-0} != 1 ]]; then
        read -r -p "Удалить группу $group со всем содержимым? Введите её имя: " answer
        [[ $answer == "$group" ]] || { echo "отменено" >&2; exit 1; }
    fi
    az group delete -n "$group" --yes
    rm -f "$dir/image" "$dir/storage" "$dir/ip" "$dir/ssh_key" "$dir/ssh_key.pub" "$dir/known_hosts"
    ;;
*)
    sed -n '1d;/^#/!q;p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac
