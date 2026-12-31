#!/usr/bin/env bash
# Запускает образ в QEMU. COM1 выводится в терминал, выход из QEMU — Ctrl+A, X.
# Дополнительные аргументы передаются QEMU.
#   IMG   образ, по умолчанию out/wsos-uefi.img
#   BOOT_BUS=nvme  загрузить IMG с NVMe в UEFI; BOOT_PEER — второй образ.
#         BOOT_NVME_ADDR и BOOT_NVME_SERIAL задают адрес и серийный номер IMG.
#   OVMF  прошивка UEFI; OVMF_VARS — шаблон переменных для раздельной прошивки
#         FIRMWARE=bios — SeaBIOS QEMU (образ из FIRMWARE=bios tools/build.sh)
#   MACHINE  q35 (по умолчанию), pc (i440fx, без AHCI: как у многих VPS) или
#         hetzner — устройства как у сервера Hetzner Cloud (по tools/hetzner.sh
#         probe): q35 с SeaBIOS, загрузочный диск на virtio-scsi и virtio-net
#         (только virtio 1.0) за корневыми портами PCIe (шины 1 и 2), DVD на
#         порту 1 AHCI; диска контента нет — сайт берётся из ramdisk
#   DISPLAY_OPT  вывод экрана QEMU, по умолчанию none
#   MEMORY  память ВМ, по умолчанию 256M (для Bun — 2G)
#   SMP   число ядер процессора (-smp), по умолчанию 1
#   CPU   модель процессора (-cpu), например max: XSAVE, AVX, AVX2 (для Bun);
#         по умолчанию модель QEMU по умолчанию
#   HOST_PORT  порт на 127.0.0.1 хоста, проброшенный на 10.0.2.15:8080 гостя (8080)
#   SSH_HOST_PORT  порт хоста для SSH гостя (10.0.2.15:22), по умолчанию HOST_PORT+1
#   SSH_GUEST_PORT  порт SSH гостя (`ssh_port` манифеста), по умолчанию 22
#   APP_PORT  порт программы в госте (например, 3000 у Bun.serve): пробрасывается
#         с порта хоста APP_HOST_PORT (по умолчанию HOST_PORT+2)
#   TLS_PORT  порт терминатора TLS в госте (443): пробрасывается с порта хоста
#         TLS_HOST_PORT (по умолчанию HOST_PORT+3)
#   DISK  диск контента на порту AHCI 1, по умолчанию out/content.img;
#         пустое значение — без диска
#   RELEASE_DISK  диск выпусков (kernel/src/release.rs). При DATA_BUS=nvme
#         NSID 2 того же контроллера, или NSID 1, если DATA_DISK не задан.
#   DATA_DISK  диск тома данных (kernel/src/volume.rs); DATA_BUS — blk
#         (по умолчанию), scsi, nvme или ahci (порт 2 SATA, q35). Для nvme на q35: 00:09.0,
#         серийный номер WSOS-DATA, NSID 1, размер LBA — NVME_LBA (512).
#         RELEASE_DISK — и адрес nbd://… (tools/nbd-faults.py: ошибки диска)
#   FILES_DISK  диск хранилища /files (kernel/src/filestore.rs): virtio-blk,
#         с FILES_BUS=scsi — за своим контроллером virtio-scsi, nvme — на своём
#         контроллере NVMe: 00:0c.0, серийный номер WSOS-FILES, NSID 1 (q35)
#   DB_DISK  диск хранилища /db (kernel/src/dbstore.rs), если нужен рядом с
#         FILES_DISK: virtio-blk
#   HOST_FLUSH=0  сбросы тома и /files не доходят до диска компьютера (fsync):
#         для замеров задержки. Скорость диска тогда задаёт только QMP
#         (block_set_io_throttle), а не то, чем занят компьютер. Сброс машины
#         данные переживают, потерю питания компьютера — нет
#   QMP_PORT  порт QMP на 127.0.0.1 (управление QEMU снаружи: tools/qmp.py,
#         функция qmp в tools/qemu-server.sh) — отказы вносятся в
#         немодифицированное ядро. QMP_ADDRESS — то же полным адресом QEMU
#         (unix:ПУТЬ): так монитор открывает wsos dev test
#   UDP_PORTS  порты UDP гостя, проброшенные с хоста (см. ниже)
#   UEFI_DRIVER=1  ещё одно устройство, в ПЗУ которого лежит драйвер UEFI: прошивка
#         измеряет его в PCR 2. Ядро это устройство не знает
#   NIC   модель сетевой карты QEMU вместо virtio-net-pci: e1000, e1000e, igb
#         (драйвер drv-e1000)
#   NETDEV  сеть QEMU вместо user-сети с пробросом порта (например, dgram для
#         tools/netlab.py); HOST_PORT тогда не используется
#   TPM   сокет управления swtpm (tools/swtpm.sh): TPM 2.0, устройство —
#         TPM_DEVICE, tpm-crb (по умолчанию) или tpm-tis
#   QEMU_REBOOT=1  перезагрузка гостя перезапускает машину в том же QEMU
#         (RTC, записанный гостем, сохраняется), а не завершает QEMU
set -euo pipefail
cd "$(dirname "$0")/.."

FIRMWARE=${FIRMWARE:-uefi}
IMG=${IMG:-out/wsos-$FIRMWARE.img}
MACHINE=${MACHINE:-q35}
firmware=()
if [[ $FIRMWARE == uefi ]]; then
    if [[ -z ${OVMF:-} ]]; then
        for candidate in /usr/share/ovmf/OVMF.fd /usr/share/qemu/OVMF.fd \
            /usr/share/OVMF/OVMF_CODE_4M.fd /usr/share/OVMF/OVMF_CODE.fd \
            /usr/share/edk2/ovmf/OVMF_CODE.fd; do
            if [[ -r $candidate ]]; then
                OVMF=$candidate
                break
            fi
        done
    fi
    if [[ ! -r ${OVMF:-} ]]; then
        echo "qemu: UEFI needs readable OVMF firmware; install ovmf or set OVMF to its path" >&2
        exit 2
    fi
    vars=${OVMF_VARS:-}
    if [[ -z $vars && ${OVMF##*/} == OVMF_CODE*.fd ]]; then
        name=${OVMF##*/}
        vars=$(dirname "$OVMF")/${name/CODE/VARS}
    fi
    if [[ -n $vars ]]; then
        if [[ ! -r $vars ]]; then
            echo "qemu: UEFI needs an OVMF variables template; set OVMF_VARS" >&2
            exit 2
        fi
        firmware=(-drive "if=pflash,unit=0,format=raw,readonly=on,file=${OVMF//,/,,}"
                  -drive "if=pflash,unit=1,format=raw,snapshot=on,file=${vars//,/,,}")
    else
        firmware=(-bios "$OVMF")
    fi
fi
HOST_PORT=${HOST_PORT:-8080}
SSH_HOST_PORT=${SSH_HOST_PORT:-$((HOST_PORT + 1))}
APP_HOST_PORT=${APP_HOST_PORT:-$((HOST_PORT + 2))}
app_fwd=
[[ -n ${APP_PORT:-} ]] && app_fwd=",hostfwd=tcp:127.0.0.1:$APP_HOST_PORT-10.0.2.15:$APP_PORT"
TLS_HOST_PORT=${TLS_HOST_PORT:-$((HOST_PORT + 3))}
[[ -n ${TLS_PORT:-} ]] && app_fwd+=",hostfwd=tcp:127.0.0.1:$TLS_HOST_PORT-10.0.2.15:$TLS_PORT"
# UDP_PORTS — порты UDP гостя через пробел: k-й (с нуля) — на хосте
# HOST_PORT+5+k (UDP; HOST_PORT+4 — QMP).
k=0
for p in ${UDP_PORTS:-}; do
    app_fwd+=",hostfwd=udp:127.0.0.1:$((HOST_PORT + 5 + k))-10.0.2.15:$p"
    k=$((k + 1))
done
# Источник случайных чисел для SSH: у процессора QEMU без KVM нет RDRAND.
rng=(-device virtio-rng-pci)
DISK=${DISK-out/content.img}
disk=()
boot=(-drive format=raw,file="$IMG")
if [[ ${BOOT_BUS:-default} == nvme ]]; then
    [[ $FIRMWARE == uefi && $MACHINE == q35 ]] || { echo "BOOT_BUS=nvme requires UEFI and q35" >&2; exit 2; }
    boot=(-drive "if=none,id=boot,format=raw,file=$IMG"
        -device "nvme,id=bootnvme,bus=pcie.0,addr=${BOOT_NVME_ADDR:-0x08},serial=${BOOT_NVME_SERIAL:-WSOS-BOOT},bootindex=0"
        -device nvme-ns,bus=bootnvme,drive=boot,nsid=1)
    if [[ -n ${BOOT_PEER:-} ]]; then
        boot+=(-drive "if=none,id=bootpeer,format=raw,file=$BOOT_PEER"
            -device nvme,id=peerboot,bus=pcie.0,addr=0x0b,serial=WSOS-BOOT-PEER,bootindex=1
            -device nvme-ns,bus=peerboot,drive=bootpeer,nsid=1)
    fi
fi
# VIRTIO_LEGACY=1 — старый интерфейс virtio (порты, без 1.0), как у машин `e2` в
# Compute Engine. Там кольца длиннее, чем нужно ядру, и нет списков дескрипторов
# вне кольца — поэтому и здесь так же.
vio=,disable-legacy=on vio_blk= vio_scsi=
net_bus=()
if [[ -n ${VIRTIO_LEGACY:-} ]]; then
    vio=,disable-legacy=off,disable-modern=on,indirect_desc=off
    vio_blk=,queue-size=1024 vio_scsi=,virtqueue_size=1024
    rng=(-device "virtio-rng-pci$vio")
    net_bus=("$vio,rx_queue_size=1024")
fi
if [[ $MACHINE == hetzner ]]; then
    [[ $FIRMWARE == bios ]] || { echo "MACHINE=hetzner: нужен FIRMWARE=bios" >&2; exit 2; }
    MACHINE=q35
    DISK=
    boot=(-device pcie-root-port,id=rp1,chassis=1,slot=1
        -device pcie-root-port,id=rp2,chassis=2,slot=2
        -device virtio-scsi-pci,id=scsi0,bus=rp2,disable-legacy=on
        -drive if=none,id=boot,format=raw,file="$IMG"
        -device scsi-hd,drive=boot,bus=scsi0.0,bootindex=0
        -drive if=none,id=cd,media=cdrom
        -device ide-cd,drive=cd,bus=ide.1
        -device pcie-root-port,id=rp5,chassis=5,slot=5)
    rng=(-device virtio-rng-pci,bus=rp5,disable-legacy=on)
    net_bus=(,bus=rp1,disable-legacy=on)
fi
if [[ -n $DISK && $MACHINE == q35 ]]; then
    # ICH9 AHCI машины q35: шина ide.N — порт N. Загрузочный образ на порту 0.
    # ide-hd не принимает read-only диск; snapshot=on не даёт изменить файл.
    disk=(-drive if=none,id=content,format=raw,snapshot=on,file="$DISK"
        -device ide-hd,drive=content,bus=ide.1)
fi
# Том данных (этап 10): DATA_DISK — файл диска, DATA_BUS — blk (virtio-blk,
# по умолчанию) или scsi (за контроллером virtio-scsi, как у Hetzner Cloud).
# NVME_IOQPAIRS — предел пар очередей I/O контроллера NVMe (1: роли делят
# одну очередь, как на томе EBS у машин с двумя vCPU).
data=()
cache=writeback
[[ ${HOST_FLUSH:-1} == 1 ]] || cache=unsafe
if [[ -n ${DATA_DISK:-} ]]; then
    data_drive=(-drive if=none,id=data,format=raw,cache=$cache,discard=unmap,file="$DATA_DISK")
    # DATA_DISCARD_ERROR=1 — диск отвечает ошибкой на команды очистки
    # (tools/test-volume-trim.sh).
    if [[ -n ${DATA_DISCARD_ERROR:-} ]]; then
        data_drive=(-blockdev "driver=raw,node-name=data,discard=unmap,file.driver=blkdebug,file.discard=unmap,file.inject-error.0.event=none,file.inject-error.0.iotype=discard,file.image.driver=file,file.image.filename=$DATA_DISK")
    fi
    # DATA_UNREAD="0 16384" — эти блоки по 4 КиБ диск не читает
    # (tools/test-volume-damaged.sh).
    if [[ -n ${DATA_UNREAD:-} ]]; then
        data_drive=(-blockdev "driver=raw,node-name=data,discard=unmap,file.driver=blkdebug,file.discard=unmap,file.image.driver=file,file.image.filename=$DATA_DISK")
        n=0
        for block in $DATA_UNREAD; do
            data_drive[1]+=",file.inject-error.$n.event=none,file.inject-error.$n.iotype=read,file.inject-error.$n.sector=$((block * 8))"
            n=$((n + 1))
        done
    fi
    # DATA_HOTPLUG=1 — диск можно отцепить на ходу (QMP device_del datadev;
    # обратно — device_add): -blockdev остаётся без устройства, -drive — нет.
    if [[ -n ${DATA_HOTPLUG:-} ]]; then
        data_drive=(-blockdev "driver=raw,node-name=data,discard=unmap,file.driver=file,file.discard=unmap,file.filename=$DATA_DISK")
    fi
    case ${DATA_BUS:-blk} in
        scsi)
            data=(-device "virtio-scsi-pci,id=scsi9$vio$vio_scsi" "${data_drive[@]}" -device scsi-hd,id=datadev,drive=data,bus=scsi9.0,scsi-id=0,lun=0)
            ;;
        nvme)
            [[ $MACHINE == q35 ]] || { echo "DATA_BUS=nvme: нужен q35" >&2; exit 2; }
            lba=${NVME_LBA:-512}
            data=("${data_drive[@]}"
                -device nvme,id=nvme0,bus=pcie.0,addr=0x09,serial=WSOS-DATA${NVME_IOQPAIRS:+,max_ioqpairs=$NVME_IOQPAIRS}
                -device "nvme-ns,bus=nvme0,drive=data,nsid=1,logical_block_size=$lba,physical_block_size=$lba")
            ;;
        ahci)
            # Порт 2 ICH9 AHCI (0 — загрузочный образ, 1 — диск контента).
            [[ $MACHINE == q35 ]] || { echo "DATA_BUS=ahci: нужен q35" >&2; exit 2; }
            data=("${data_drive[@]}" -device ide-hd,drive=data,bus=ide.2)
            ;;
        *)
            data=("${data_drive[@]}" -device "virtio-blk-pci,drive=data$vio$vio_blk")
            ;;
    esac
fi
# Диск выпусков (kernel/src/release.rs): RELEASE_DISK — файл, virtio-blk,
# после диска тома (ядро берёт под выпуски последний пустой диск). С
# DATA_BUS=scsi — следующий LUN того же контроллера, как тома Hetzner Cloud
# (общая очередь virtio у тома и выпусков).
# STORE_DISKS — диски хранилищ /files и /db при DATA_BUS=scsi, по одному в
# строке: LUN между томом и выпусками.
lun=1
while [[ ${DATA_BUS:-blk} == scsi ]] && IFS= read -r store; do
    [[ -n $store ]] || continue
    data+=(-drive "if=none,id=store$lun,format=raw,cache=writeback,file=$store"
        -device "scsi-hd,drive=store$lun,bus=scsi9.0,scsi-id=0,lun=$lun")
    lun=$((lun + 1))
done <<<"${STORE_DISKS:-}"
if [[ -n ${RELEASE_DISK:-} ]]; then
    data+=(-drive if=none,id=releases,format=raw,cache=writeback,file="$RELEASE_DISK")
    if [[ ${DATA_BUS:-blk} == scsi && -n ${DATA_DISK:-} ]]; then
        data+=(-device scsi-hd,drive=releases,bus=scsi9.0,scsi-id=0,lun=$lun)
    elif [[ ${DATA_BUS:-blk} == nvme ]]; then
        [[ $MACHINE == q35 ]] || { echo "DATA_BUS=nvme: нужен q35" >&2; exit 2; }
        lba=${NVME_LBA:-512}
        nsid=2
        if [[ -z ${DATA_DISK:-} ]]; then
            data+=(-device nvme,id=nvme0,bus=pcie.0,addr=0x09,serial=WSOS-DATA${NVME_IOQPAIRS:+,max_ioqpairs=$NVME_IOQPAIRS})
            nsid=1
        fi
        data+=(-device "nvme-ns,bus=nvme0,drive=releases,nsid=$nsid,logical_block_size=$lba,physical_block_size=$lba")
    else
        data+=(-device "virtio-blk-pci,drive=releases$vio$vio_blk")
    fi
fi
# Диск хранилища /files (этап 17) — последним: том и выпуски берут свои
# пустые диски раньше.
if [[ -n ${FILES_DISK:-} ]]; then
    data+=(-drive if=none,id=files,format=raw,cache=$cache,file="$FILES_DISK")
    if [[ ${FILES_BUS:-blk} == scsi ]]; then
        data+=(-device "virtio-scsi-pci,id=scsi8$vio$vio_scsi" -device scsi-hd,drive=files,bus=scsi8.0,scsi-id=0,lun=0)
    elif [[ ${FILES_BUS:-blk} == nvme ]]; then
        [[ $MACHINE == q35 ]] || { echo "FILES_BUS=nvme: нужен q35" >&2; exit 2; }
        lba=${NVME_LBA:-512}
        data+=(-device nvme,id=nvme8,bus=pcie.0,addr=0x0c,serial=WSOS-FILES
            -device "nvme-ns,bus=nvme8,drive=files,nsid=1,logical_block_size=$lba,physical_block_size=$lba")
    else
        data+=(-device "virtio-blk-pci,drive=files$vio$vio_blk")
    fi
fi
if [[ -n ${DB_DISK:-} ]]; then
    data+=(-drive if=none,id=db,format=raw,cache=$cache,file="$DB_DISK" -device "virtio-blk-pci,drive=db$vio$vio_blk")
fi
qmp=()
[[ -n ${QMP_PORT:-} ]] && QMP_ADDRESS=tcp:127.0.0.1:$QMP_PORT
[[ -n ${QMP_ADDRESS:-} ]] && qmp=(-qmp "$QMP_ADDRESS,server=on,wait=off")
# WSL2 can request TCG explicitly even when a /dev/kvm device is visible.
accel=${WSOS_QEMU_ACCEL:-auto}
if [[ $accel == auto ]]; then
    accel=tcg
    [[ -w /dev/kvm ]] && accel=kvm
fi

# slirp (сеть `user`) держит дескриптор на каждое проброшенное соединение,
# пока его TCP к гостю не дойдёт до CLOSED (до ~10 с после закрытия), а
# очередь приёма проброса — одно соединение. При 1024 дескрипторах (Ubuntu
# по умолчанию) нагрузка тестов в ~1000 соединений в секунду упирается в
# предел: QEMU перестаёт принимать соединения на ~9 с, хост молча роняет
# SYN, клиенты ждут повторов SYN (откат в test-swap на KVM).
ulimit -n "$(ulimit -Hn)" 2>/dev/null || true

no_reboot=(-no-reboot)
[[ ${QEMU_REBOOT:-0} == 1 ]] && no_reboot=()

# RTC — время CMOS машины (`-rtc base=`), например 2020-01-01T00:00:00.
rtc=()
[[ -n ${RTC:-} ]] && rtc=(-rtc "base=$RTC,clock=host")

tpm=()
if [[ -n ${TPM:-} ]]; then
    # swtpm после прошлой машины запускается заново (tools/swtpm.sh).
    for ((i = 0; i < 50; i++)); do [[ -S $TPM ]] && break; sleep .1; done
    tpm=(-chardev "socket,id=tpm,path=$TPM" -tpmdev emulator,id=tpm0,chardev=tpm
    -device "${TPM_DEVICE:-tpm-crb},tpmdev=tpm0")
fi

driver=()
[[ ${UEFI_DRIVER:-0} == 1 ]] && driver=(-device edu,romfile=efi-e1000.rom)

netdev=${NETDEV:-user,id=n0,hostfwd=tcp:127.0.0.1:$HOST_PORT-10.0.2.15:8080,hostfwd=tcp:127.0.0.1:$SSH_HOST_PORT-10.0.2.15:${SSH_GUEST_PORT:-22}$app_fwd}
# Занятый порт — понятный отказ: QEMU называет проброс, но не говорит, что делать,
# а тест, который ждёт ответа, получил бы его от чужой машины.
# Сам, без tools/env.sh: в образе wsos-dev этот файл лежит один.
for port in $(grep -oE 'tcp:127\.0\.0\.1:[0-9]+' <<<"$netdev,${QMP_ADDRESS:-}" | cut -d: -f3); do
    ! (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null ||
        { echo "qemu: port $port on 127.0.0.1 is in use; set another HOST_PORT" >&2; exit 2; }
done

exec qemu-system-x86_64 -machine "$MACHINE" -accel "$accel" -m "${MEMORY:-256M}" -smp "${SMP:-1}" ${CPU:+-cpu "$CPU"} \
    -display "${DISPLAY_OPT:-none}" "${no_reboot[@]}" \
    "${firmware[@]}" \
    "${boot[@]}" \
    "${disk[@]}" \
    "${data[@]}" \
    -netdev "$netdev" \
    "${rng[@]}" \
    -device "${NIC:-virtio-net-pci},netdev=n0${net_bus[*]}" \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
    "${qmp[@]}" "${rtc[@]}" "${tpm[@]}" "${driver[@]}" \
    -serial stdio "$@"
