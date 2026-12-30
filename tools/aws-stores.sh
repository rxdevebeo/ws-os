#!/usr/bin/env bash
# /data, выпуски, /files и /db на четырёх пустых томах EBS, как в docs/INSTALL.md
# (NVMe disks): ядро размечает тома, программа пишет в оба хранилища, и после
# принудительной остановки машины всё на месте.
#
#   tools/aws-stores.sh [ТИП]   (по умолчанию t3.micro)
#
# Все ресурсы стенда удаляются в конце, в том числе после ошибки; если на стенде
# уже что-то есть, скрипт не начинает. Ключи AWS — как у tools/aws.py.
set -euo pipefail
cd "$(dirname "$0")/.."
type=${1:-t3.micro}
aws() { PYTHONUTF8=1 python3 -I tools/aws.py "$@"; }
[[ $(aws list) == ничего ]] || { echo "на стенде AWS уже есть ресурсы: $(aws list)" >&2; exit 1; }
mkdir -p out/aws
work=$(mktemp -d out/aws/stores.XXXXXX)
id=
cleanup() {
    rc=$?
    [[ -z $id ]] || aws console "$id" >"$work/last-com1.log" 2>/dev/null || true
    aws down || rc=1
    echo "журналы: $work"
    exit $rc
}
trap cleanup EXIT

mkdir -p "$work/root/bin" "$work/config/storage"
disks=(data:sdf releases:sdg files:sdh db:sdi)
for disk in "${disks[@]}"; do
    printf '*\nebs %s\n1\nnew\n' "${disk#*:}" >"$work/config/storage/nvme-${disk%:*}"
done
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
PLATFORM=aws WSOS_SSH_DIR=/nonexistent OUT="$work/wsos.img" ROOTFS="$work/root" MANIFEST="$work/manifest.toml" \
    SECRETS="$work/config" tools/build.sh >"$work/build.log" 2>&1 || { tail -20 "$work/build.log"; exit 1; }

ami=$(aws upload "$work/wsos.img" "wsos-stores-$(date -u +%Y%m%d-%H%M%S)")
gid=$(aws group 22)
read -r id _ < <(AWS_EMPTY_DISKS="${disks[*]#*:}" aws launch "$ami" "$type" "$gid")
echo "машина $id ($type), образ $ami"
marker() { # СТРОКА — в выводе COM1
    for _ in $(seq 60); do
        aws console "$id" >>"$work/com1" 2>/dev/null || true
        grep -Fq -- "$1" "$work/com1" && { echo "  есть: $1"; return 0; }
        sleep 10
    done
    echo "FAIL aws-stores: нет «$1» за 10 минут, COM1: $work/com1" >&2
    return 1
}
for line in 'NVMe /files: blank disk formatted' 'NVMe /db: blank disk formatted' 'stores: files written' 'stores: db written'; do
    marker "$line"
done
aws restart "$id" >/dev/null
marker 'stores: files restored'
marker 'stores: db restored'
grep -aE 'nvme:|volume:|files:|db:|release:|stores:' "$work/com1" | sort -u | cut -c1-180 | head -50
echo "ok   /files и /db на томах EBS: размечены, записанное цело после остановки машины ($type)"
