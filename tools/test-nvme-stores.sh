#!/usr/bin/env bash
# Хранилища /files и /db на назначенных дисках NVMe (storage/nvme-files,
# storage/nvme-db):
#   - ошибка назначения: пустой диск другой шины вместо NVMe не берётся;
#   - mount не размечает пустой диск, format размечает;
#   - записанное программой цело после сбоя питания;
#   - new: диск, который отдаёт шум вместо нулей, как новый том EBS, размечается,
#     а с одной меткой чужой файловой системы не меняется; format шум не трогает;
#   - одно пространство имён у двух ролей — отказ обеим;
#   - /data, /files и /db на одном контроллере с одной очередью (как на томах
#     Google Cloud, где диски машины — пространства имён одного контроллера).
# Полные проверки хранилищ на NVMe — FILES_BUS=nvme у test-files.sh и test-db.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p out
work=$(mktemp -d out/test-nvme-stores.XXXXXX)
mkdir -p "$work/root/bin" "$work/config/storage"
cat >"$work/manifest.toml" <<'EOF'
volume = true

[program.check]
command = ["/bin/check"]
profile = "unrestricted"
restart = false
files = true
files_mib = 16
db = true
db_mib = 16
EOF
${CC:-cc} -Os -fno-builtin -fno-stack-protector -nostdlib -static -no-pie -o "$work/root/bin/check" tools/nvme-stores-check.c

vm=
stop() {
    [[ -z $vm ]] || { kill -9 "$vm" 2>/dev/null || true; wait "$vm" 2>/dev/null || true; vm=; }
}
trap stop EXIT
fail() {
    echo "FAIL NVMe stores: $*" >&2
    exit 1
}

# role ИМЯ СЕРИЙНЫЙ_НОМЕР NSID РЕЖИМ
role() { printf '*\n%s\n%s\n%s\n' "$2" "$3" "$4" >"$work/config/storage/nvme-$1"; }
build() {
    FIRMWARE=bios PROFILE=dev OUT="$work/$1.img" ROOTFS="$work/root" MANIFEST="$work/manifest.toml" \
        SECRETS="$work/config" tools/build.sh >"$work/$1.build" 2>&1 || { tail -20 "$work/$1.build" >&2; fail "сборка $1"; }
}
own=(-drive "if=none,id=f,format=raw,file=$work/files.img" -device nvme,id=nf,bus=pcie.0,addr=0x0c,serial=WSOS-FILES
    -device nvme-ns,bus=nf,drive=f,nsid=1
    -drive "if=none,id=d,format=raw,file=$work/db.img" -device nvme,id=nd,bus=pcie.0,addr=0x0d,serial=WSOS-DB
    -device nvme-ns,bus=nd,drive=d,nsid=1,logical_block_size=4096,physical_block_size=4096)
shared=(-drive "if=none,id=f,format=raw,file=$work/files.img" -device nvme-ns,bus=nvme0,drive=f,nsid=2
    -drive "if=none,id=d,format=raw,file=$work/db.img" -device nvme-ns,bus=nvme0,drive=d,nsid=3)
# boot ИМЯ ОБРАЗ АРГУМЕНТЫ_QEMU… — до конца программы, затем сбой питания.
boot() {
    local name=$1 image=$2
    shift 2
    log=$work/$name.log
    FIRMWARE=bios MACHINE=q35 DATA_BUS=nvme DISK= RELEASE_DISK= FILES_DISK= IMG="$work/$image.img" \
        DATA_DISK="$work/data.img" NETDEV=user,id=n0 tools/qemu.sh "$@" \
        </dev/null >"$log" 2>&1 &
    vm=$!
    local until=$((SECONDS + ${TIMEOUT:-600}))
    until grep -aq 'stores: end' "$log"; do
        ((SECONDS < until)) || fail "$name: программа не закончила, лог: $log"
        kill -0 "$vm" 2>/dev/null || fail "$name: QEMU завершился, лог: $log"
        sleep 0.5
    done
    stop
}
has() { grep -aq -- "$1" "$log" || fail "нет строки «$1», лог: $log"; }
fresh() {
    rm -f "$work"/{data,files,db,spare}.img
    truncate -s 160M "$work"/{data,files,db,spare}.img
}
untouched() { cmp -s -n 1048576 "$work/$1.img" /dev/zero || fail "диск $1 изменён, лог: $log"; }

fresh
role data WSOS-DATA 1 format
role files WRONG 1 format
role db WSOS-DB 1 mount
build refused
boot refused refused "${own[@]}" -drive "if=none,id=s,format=raw,file=$work/spare.img" -device virtio-blk-pci,drive=s
has 'NVMe /files: no NVMe controller matches'
has 'stores: files EIO'
has 'its assignment says mount'
has 'stores: db EIO'
for disk in files db spare; do untouched "$disk"; done
echo "ok   ошибка назначения и mount: ни один пустой диск не размечен, программа получает EIO"

role files WSOS-FILES 1 format
role db WSOS-DB 1 format
build format
boot format format "${own[@]}"
has 'NVMe /files: blank disk formatted'
has 'NVMe /db: blank disk formatted'
has 'stores: files written'
has 'stores: db written'
role files WSOS-FILES 1 mount
role db WSOS-DB 1 mount
build mount
boot restored mount "${own[@]}"
has 'stores: files restored'
has 'stores: db restored'
echo "ok   format размечает, записанное цело после сбоя питания"

# Как новый том EBS: первые 4 КиБ — нули, дальше шум.
noisy() {
    head -c 160M /dev/urandom >"$work/$1.img"
    dd if=/dev/zero of="$work/$1.img" bs=4096 count=1 conv=notrunc status=none
}
for disk in data files db; do noisy "$disk"; done
# Метка Btrfs на 64 КиБ: в остальном диск — тот же шум.
dd if=/dev/zero of="$work/db.img" bs=4096 seek=16 count=1 conv=notrunc status=none
printf _BHRfS_M | dd of="$work/db.img" bs=1 seek=$((65536 + 64)) conv=notrunc status=none
sum=$(sha256sum "$work/db.img")
role data WSOS-DATA 1 new
role files WSOS-FILES 1 new
role db WSOS-DB 1 new
build new
boot new new "${own[@]}"
has 'NVMe /data: blank disk formatted'
has 'NVMe /files: blank disk formatted'
has 'stores: files written'
has 'not a new disk, there is data in block 16'
has 'stores: db EIO'
[[ $(sha256sum "$work/db.img") == "$sum" ]] || fail "диск с меткой Btrfs изменён, лог: $log"
noisy db
sum=$(sha256sum "$work/db.img")
role db WSOS-DB 1 format
build noise-format
boot noise-format noise-format "${own[@]}"
has 'stores: files restored'
has 'stores: db EIO'
[[ $(sha256sum "$work/db.img") == "$sum" ]] || fail "format изменил непустой диск, лог: $log"
boot new-again new "${own[@]}"
has 'stores: files restored'
has 'stores: db written'
echo "ok   new размечает новый том EBS, размеченный и чужой диск не трогает"

fresh
role files WSOS-DB 1 format
role db WSOS-DB 1 format
build duplicate
boot duplicate duplicate "${own[@]}"
has 'NVMe /files: NVMe namespace assigned to /files or /db'
has 'NVMe /db: NVMe namespace assigned to /files or /db'
for disk in files db; do untouched "$disk"; done
echo "ok   одно пространство имён у двух ролей: отказ обеим"

role files WSOS-DATA 2 format
role db WSOS-DATA 3 format
build shared
NVME_IOQPAIRS=1 boot shared shared "${shared[@]}"
has 'ns 3: I/O queue 1 (shared)'
has 'stores: files written'
has 'stores: db written'
NVME_IOQPAIRS=1 boot shared-again shared "${shared[@]}"
has 'stores: files restored'
has 'stores: db restored'
echo "ok   /data, /files и /db на одном контроллере с одной очередью"
echo "ok   NVMe stores ($work)"
