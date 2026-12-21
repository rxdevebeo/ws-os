#!/usr/bin/env bash
# Загрузка на машине Hyper-V второго поколения: OpenVMM на KVM, прошивка
# Microsoft mu_msvm, диск и сеть на VMBus. Ядро получает адрес по DHCP и отвечает
# по HTTP, с экраном и без него: короткие ответы одинаковы, большой файл сайта
# совпадает с исходным.
#
# Основной вариант прошивки (ядро DXE на Rust) не отображает свободную память
# после ExitBootServices — так проверяются свои таблицы страниц загрузчика
# (vendor/bootloader/uefi/src/identity.rs); с OVMF эту ошибку не увидеть.
#
#   OPENVMM     программа openvmm (сборка CI github.com/microsoft/openvmm)
#   MSVM        файлы прошивки MSVM.fd через пробел (выпуски
#               github.com/microsoft/mu_msvm: firmware-RELEASE-X64-CLANGPDB
#               и она же с -legacy)
#   IMG         готовый образ UEFI; по умолчанию собирается свой
#   STORVSC     1 — ядро с фичей storvsc-test и второй диск: чтение, запись,
#               прерывание шины, отключение от неё
#               (kernel/src/blk/storvsc/test.rs); записанное ядром проверяется
#               и в файле диска. Машина одна на прошивку, без экрана
#   VOLUME      1 — программа manifests/volume.toml (нужен BUN, как в
#               tools/test-volume.sh) и том данных на диске VMBus: SQLite, сброс
#               машины посреди вставок, после загрузки строки на месте. Одна
#               машина на прошивку, без экрана
#   AZURE       1 — службы Azure (tools/fake-azure.py на адресе хоста, ядро
#               собрано с WSOS_CLOUD_TEST): отчёт о готовности, ключ SSH из
#               метаданных и вход им; затем команда OpenVMM `shutdown` (служба
#               Hyper-V) — штатная остановка и выключение машины, на второй
#               загрузке `shutdown -r` — перезагрузка. Одна машина на прошивку
#   SMP         процессоров (по умолчанию 1)
#   HOST_PORT   порт на хосте для HTTP (по умолчанию 18280), программа — +2;
#               каждой следующей машине — на 10 больше
set -euo pipefail
cd "$(dirname "$0")/.."

TIMEOUT=${TIMEOUT:-60}
[[ -x ${OPENVMM:-} ]] || { echo "skip openvmm: OPENVMM не задан"; exit 0; }
[[ -n ${MSVM:-} ]] || { echo "skip openvmm: MSVM не задан"; exit 0; }
[[ -w /dev/kvm ]] || { echo "skip openvmm: нет доступа к /dev/kvm"; exit 0; }

STORVSC=${STORVSC:-0}
VOLUME=${VOLUME:-0}
AZURE=${AZURE:-0}
work=out/test-openvmm-azure
HOST_PORT=${HOST_PORT:-18280}
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
if [[ $VOLUME == 1 && ! -x $BUN ]]; then
    echo "skip openvmm: нет $BUN"
    exit 0
fi
img=${IMG:-}
if [[ -z $img ]]; then
    img=out/test-openvmm.img
    features=${FEATURES:-}
    [[ $STORVSC == 1 ]] && features=storvsc-test${features:+,$features}
    export FEATURES=$features FIRMWARE=uefi OUT=$img WSOS_TEST_ROUTES=1 WSOS_TRUST_GATEWAY=1
    # Клиенты с хоста приходят с адресов сети OpenVMM: лимиты на адрес — не к ним.
    export WSOS_TRUST_NET=10.0.0.0/24
    # Сайт — в ramdisk: диска AHCI у машины нет.
    export RAMDISK=out/content.img
    if [[ $VOLUME == 1 ]]; then
        ROOTFS=$(BUN=$BUN tools/bun-rootfs.sh) MANIFEST=manifests/volume.toml tools/build.sh >/dev/null
    elif [[ $AZURE == 1 ]]; then
        rm -rf "$work"
        mkdir -p "$work/secrets/audit"
        python3 -c 'import secrets; print(secrets.token_hex(32))' >"$work/secrets/audit/key"
        azure_port=$((HOST_PORT + 9))
        # Гость приходит через NAT OpenVMM на адрес хоста, а не на 168.63.129.16.
        host=$(hostname -I | awk '{print $1}')
        env -u WSOS_SSH_DIR WSOS_CLOUD_TEST=$host:$azure_port SECRETS=$work/secrets \
            MANIFEST=manifests/ssh-firstboot.toml tools/build.sh >/dev/null
    else
        tools/build.sh >/dev/null
    fi
fi
expect=("vmbus: connected")
ready="http: listening"
memory=1GB
disks=()
data=out/test-openvmm-data.img
if [[ $STORVSC == 1 ]]; then
    ready="stage 1 complete"
    expect+=("storvsc-test passed" "the bus is stopped")
else
    expect+=("net: netvsc: version" "net: dhcp: ip")
fi
if [[ $VOLUME == 1 ]]; then
    ready="volume app listening"
    memory=2GB
fi
if [[ $AZURE == 1 ]]; then
    ready="azure: reported ready"
    # Пульса OpenVMM не предлагает: его проверит только Azure.
    expect+=("hyperv: shutdown: version" "ssh: listening on port 22")
fi
[[ $STORVSC != 1 && $VOLUME != 1 && $AZURE != 1 ]] || disks=(--disk "file:$data,on=scsi0")
# Диск проверки: узор 1 для ядра (`make`) и то, что оно записало (`check`);
# номера блоков и узор — как в kernel/src/blk/storvsc/test.rs.
data_disk() {
    python3 - "$1" "$data" <<'PY'
import struct
import sys

BLOCK, BLOCKS, MASK = 4096, 16384, (1 << 64) - 1


def pattern(seed, block):
    words = (((block * 512 + i) * 0x9E3779B97F4A7C15 & MASK) ^ seed for i in range(512))
    return struct.pack("<512Q", *words)


given = range(256, 1280)
written = {*range(4096, 6144), *range(8192, 8592, 3), BLOCKS - 1}
action, path = sys.argv[1:]
if action == "make":
    with open(path, "wb") as f:
        f.truncate(BLOCKS * BLOCK)
        f.seek(given[0] * BLOCK)
        f.writelines(pattern(1, b) for b in given)
else:
    with open(path, "rb") as f:
        for b in range(BLOCKS):
            want = pattern(1, b) if b in given else pattern(2, b) if b in written else bytes(BLOCK)
            if f.read(BLOCK) != want:
                sys.exit(f"FAIL openvmm: блок {b} файла диска не тот")
PY
}
vm= fake=
trap '[[ -z $vm ]] || kill $vm 2>/dev/null || true; [[ -z $fake ]] || kill $fake 2>/dev/null || true; rm -f "${repl:-}"' EXIT
if [[ $AZURE == 1 ]]; then
    mkdir -p "$work"
    rm -f "$work/ssh_key" "$work/ssh_key.pub"
    ssh-keygen -q -t ed25519 -N '' -C azure@laptop -f "$work/ssh_key"
    cp "$work/ssh_key.pub" "$work/key.pub"
    python3 -I tools/fake-azure.py "${azure_port:-$((HOST_PORT + 9))}" "$work" &
    fake=$!
fi
fail() {
    echo "FAIL openvmm $name: $*, журналы: $log, ${log%.log}.vmm.log" >&2
    exit 1
}
get() { curl --silent --show-error --fail --max-time "${2:-20}" "$1"; }
stop() {
    kill "${1:--TERM}" $vm 2>/dev/null || true
    wait $vm 2>/dev/null || true
    vm=
}

# Короткие ответы одинаковы, большой файл цел, в том числе четырьмя
# соединениями сразу. 8 МиБ — отправка большими сегментами.
network() {
    local first got big=out/gen/BIG.BIN start ms pids=()
    first=$(get "$url/" | sha256sum) || fail "GET / не ответил"
    for ((i = 0; i < 300; i++)); do
        got=$(get "$url/" | sha256sum) || fail "запрос $i не прошёл"
        [[ $got == "$first" ]] || fail "ответ $i отличается от первого"
    done
    start=$(date +%s%N)
    get "$url/BIG.BIN" 60 | cmp -s - "$big" || fail "BIG.BIN не тот"
    ms=$((($(date +%s%N) - start) / 1000000))
    for i in 1 2 3 4; do
        get "$url/BIG.BIN" 60 | cmp -s - "$big" &
        pids+=($!)
    done
    for i in "${pids[@]}"; do wait "$i" || fail "BIG.BIN не тот при четырёх соединениях"; done
    echo "     300 одинаковых ответов, 8 МиБ за $ms мс и четырежды разом;" \
        "$(get "$url/metrics" | grep -E '^(rx_frames|rx_bad_length|rx_csum_device|tx_frames|tx_dropped|tx_ring_full) ' | tr '\n' ' ')"
}

volume_write() {
    local out k
    grep -aq "volume: .*blank disk formatted" "$log" || fail "диск не размечен"
    out=$(get "$app/init") || fail "/init: $out"
    for k in $(seq 1 50); do get "$app/insert?k=$k" >/dev/null || fail "вставка $k"; done
    echo "     50 транзакций, с fsync $(get "$app/bench?n=50" 60) мс каждая"
    get "$app/burst?from=1000" >/dev/null || fail "/burst"
    for ((k = 0; k < 60; k++)); do
        grep -aq "burst acked 1150" "$log" && return
        sleep 1
    done
    fail "поток вставок не идёт"
}

volume_check() {
    local acked n
    acked=$(grep -ao "burst acked [0-9]*" "$1" | tail -1 | awk '{print $3}')
    ! grep -aq "blank disk formatted" "$log" || fail "том размечен заново"
    [[ $(get "$app/check" 60) == ok ]] || fail "integrity_check"
    n=$(get "$app/count?from=1&to=50")
    ((n == 50)) || fail "строк 1..50: $n из 50"
    n=$(get "$app/count?from=1000&to=$acked")
    ((n == acked - 999)) || fail "потеряны подтверждённые строки: в 1000..$acked их $n"
    echo "     после сброса машины строки 1..50 и 1000..$acked на месте"
}

# Отчёт о готовности дошёл, ключ из метаданных пускает в консоль, команда
# хоста останавливает машину (`$1`: shutdown или shutdown -r).
azure() {
    local out
    grep -q "<InstanceId>66666666-7777-8888-9999-aaaaaaaaaaaa._wsos-vm</InstanceId>" "$work/health" ||
        fail "отчёт о готовности: $(cat "$work/health" 2>/dev/null)"
    out=$(timeout 60 ssh -F /dev/null -p "$((port - 10 + 3))" -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes \
        -o IdentityAgent=none -i "$work/ssh_key" wsos@127.0.0.1 keys </dev/null) || fail "вход по SSH: $out"
    grep -q "azure@laptop (metadata azure)" <<<"$out" || fail "keys: $out"
    echo "$1" >&7
    for ((i = 0; i < 60; i++)); do
        grep -aq "clean stop done" "$log" && [[ $2 == "powering off" ]] && break
        (($(grep -ac "azure: reported ready" "$log") >= 2)) && break
        sleep 1
    done
    grep -aq "hyperv: the host asks to stop: stopping programs and $2" "$log" || fail "нет остановки по команде хоста"
    if [[ $2 == "powering off" ]]; then
        grep -aq "clean stop done" "$log" || fail "остановка не закончилась"
        # Не выключилась — через секунду ядро пишет об этом.
        sleep 5
        ! grep -aq "ACPI power off failed" "$log" || fail "машина не выключилась"
    else
        (($(grep -ac "boot: kernel_main" "$log") == 2)) || fail "машина не загрузилась снова"
        grep -q "<InstanceId>" "$work/health" || fail "нет отчёта после перезагрузки"
    fi
    echo "     отчёт о готовности и ключ Azure; $1 — $2"
}

# Загружает машину до строки $ready и проверяет журнал. Порты — новые: прежние
# ещё в TIME-WAIT, а OpenVMM их тогда не занимает.
port=$HOST_PORT
# Ввод OpenVMM — канал: в него пишутся команды (дескриптор 7), а пока он открыт,
# OpenVMM не завершается.
repl=$(mktemp -u)
mkfifo "$repl"
exec 7<>"$repl"
start() {
    local fw=$1; shift
    url=http://127.0.0.1:$port app=http://127.0.0.1:$((port + 2))
    rm -f "$log"
    "$OPENVMM" --hypervisor kvm -m "$memory" -p "${SMP:-1}" --uefi firmware="$fw" \
        --vmbus-scsi id=scsi0 --disk "memdiff:file:$img,on=scsi0" "${disks[@]}" \
        --net "consomme:hostfwd=tcp:127.0.0.1:$port-:8080,hostfwd=tcp:127.0.0.1:$((port + 2))-:3000,hostfwd=tcp:127.0.0.1:$((port + 3))-:22" \
        --com1 "file=$log" --log-file "${log%.log}.vmm.log" "$@" \
        <"$repl" >/dev/null 2>&1 &
    vm=$!
    port=$((port + 10))
    for ((i = 0; i < TIMEOUT; i++)); do
        if grep -aq "$ready" "$log" 2>/dev/null; then break; fi
        kill -0 $vm 2>/dev/null || break
        grep -aq "triple fault" "${log%.log}.vmm.log" 2>/dev/null && break
        sleep 1
    done
    for pattern in "UEFI bootloader started" "hypervisor Microsoft Hv" "${expect[@]}" "stage 1 complete" "$ready"; do
        grep -aq "$pattern" "$log" || fail "нет «$pattern»"
    done
}
healthy() {
    local bad="EXCEPTION|panicked|FAIL"
    # После storvsc-test шина отключена: дальше ядро верно пишет об ошибках.
    [[ $STORVSC == 1 ]] || bad+="|ERROR"
    ! grep -aE "$bad" "$log" >&2 || fail "сбой ядра"
}

boot() {
    name=$1 log=out/test-openvmm-$1.log
    local fw=$2; shift 2
    [[ $STORVSC != 1 ]] || data_disk make
    if [[ $VOLUME == 1 ]]; then
        rm -f "$data"
        truncate -s 256M "$data"
        start "$fw" "$@"
        volume_write
        stop -KILL
        healthy
        mv "$log" "${log%.log}-before.log"
        start "$fw" "$@"
        volume_check "${log%.log}-before.log"
    elif [[ $AZURE == 1 ]]; then
        rm -f "$data" "$work/health"
        truncate -s 256M "$data"
        start "$fw" "$@"
        azure shutdown "powering off"
        stop
        healthy
        mv "$log" "${log%.log}-off.log"
        mv "${log%.log}.vmm.log" "${log%.log}-off.vmm.log"
        rm -f "$work/health"
        start "$fw" "$@"
        azure "shutdown -r" rebooting
    else
        start "$fw" "$@"
        [[ $STORVSC == 1 ]] || network
    fi
    stop
    healthy
    [[ $STORVSC != 1 ]] || data_disk check
    echo "ok   openvmm $name"
}

n=0
for fw in $MSVM; do
    n=$((n + 1))
    boot "$n" "$fw"
    [[ $STORVSC == 1 || $VOLUME == 1 || $AZURE == 1 ]] || boot "$n-gfx" "$fw" --gfx
done
