#!/usr/bin/env bash
# UEFI boot, GPT roles, SMART, FAT32 site and two-member NVMe data volume.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p out
work=$(mktemp -d out/test-nvme-platform.XXXXXX)
mkdir -p "$work/config/storage" "$work/config/ssh" "$work/config/release" "$work/root/bin"
keys=$(mktemp -d)
host_port=${NVME_PLATFORM_PORT:-19640}
url=http://127.0.0.1:$host_port
primary_serial=${NVME_PLATFORM_PRIMARY_SERIAL:-WSOS-BOOT}
peer_serial=${NVME_PLATFORM_PEER_SERIAL:-WSOS-BOOT-PEER}
vm=
stop() {
    if [[ -n $vm ]]; then
        kill "$vm" 2>/dev/null || true
        wait "$vm" 2>/dev/null || true
        vm=
    fi
}
cleanup() {
    stop
    rm -f "$keys"/{host_ed25519,client,release}{,.pub} "$keys/authorized_keys"
    rmdir "$keys"
}
trap cleanup EXIT
primary_data=43940029-efd3-4e2c-aad1-211be99abdae
peer_data=40992303-c1c0-4d03-9c51-17834a5af788
primary_site=d7bd52f3-10d4-4eff-9651-a2687c4bd120
primary_release=12b4816d-4550-4dad-8d7c-2abf2ccafb20
peer_release=27cee5b5-942b-4108-b8d1-69d3133c148d

printf '00:08.0\n%s\n1\nformat\ngpt %s\n' "$primary_serial" "$primary_data" >"$work/config/storage/nvme-data"
# Зеркало — по серийному номеру на любом PCI-адресе (`*`, как на EC2).
printf '*\n%s\n1\nformat\ngpt %s\n' "$peer_serial" "$peer_data" >"$work/config/storage/nvme-mirror"
printf '00:08.0\n%s\n1\nmount\ngpt %s\n' "$primary_serial" "$primary_site" >"$work/config/storage/nvme-site"
printf '00:08.0\n%s\n1\nformat\ngpt %s\n' "$primary_serial" "$primary_release" >"$work/config/storage/nvme-releases"
printf '00:0b.0\n%s\n1\nformat\ngpt %s\n' "$peer_serial" "$peer_release" >"$work/config/storage/nvme-releases-mirror"
for key in host_ed25519 client release; do
    ssh-keygen -q -t ed25519 -N '' -f "$keys/$key"
done
cp "$keys/client.pub" "$keys/authorized_keys"
cp "$keys/release.pub" "$work/config/release/ed25519.pub"
python3 -I tools/ssh-keys.py host-seed "$keys/host_ed25519" >"$work/config/ssh/host_ed25519"
cat >"$work/manifest.toml" <<'EOF'
volume = true

[program.check]
command = ["/bin/check"]
profile = "unrestricted"
restart = false
EOF
cat >"$work/check.c" <<'EOF'
static long call(long n, long a, long b, long c) {
    long result;
    __asm__ volatile ("syscall" : "=a"(result) : "a"(n), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory");
    return result;
}

#define MESSAGE(s) call(1, 1, (long)(s), sizeof(s) - 1)

void _start(void) {
    const char path[] = "/data/nvme-check";
    unsigned char data = 0;
    long fd = call(2, (long)path, 0, 0);
    if (fd >= 0) {
        if (call(0, fd, (long)&data, 1) == 1 && data == 0xdb)
            MESSAGE("nvme platform: restored\n");
    } else if (fd == -2) {
        fd = call(2, (long)path, 65, 0600);
        data = 0xdb;
        if (fd >= 0 && call(1, fd, (long)&data, 1) == 1 && call(74, fd, 0, 0) == 0)
            MESSAGE("nvme platform: fsync ok\n");
    }
    call(60, 0, 0, 0);
    __builtin_unreachable();
}
EOF
${CC:-cc} -Os -fno-builtin -fno-stack-protector -nostdlib -static -no-pie -o "$work/root/bin/check" "$work/check.c"
features=
[[ ${NVME_PLATFORM_HWIRQ:-0} == 1 ]] && features=nvme-hardware-irq-test
FIRMWARE=uefi FEATURES="$features" WSOS_SSH_DIR="$keys" WSOS_NET_QUEUE=256 WSOS_TEST_ROUTES=1 OUT="$work/base.img" ROOTFS="$work/root" \
    MANIFEST="$work/manifest.toml" SECRETS="$work/config" tools/build.sh >/dev/null

cp "$work/base.img" "$work/primary.img"
cp "$work/base.img" "$work/peer.img"
truncate -s 480M "$work/primary.img" "$work/peer.img"
sgdisk --move-second-header --set-alignment=2048 --randomize-guids --new=2:0:+160M --partition-guid="2:$primary_data" \
    --new=3:0:+64M --partition-guid="3:$primary_site" --new=4:0:+32M --partition-guid="4:$primary_release" "$work/primary.img" >/dev/null
sgdisk --move-second-header --set-alignment=2048 --randomize-guids --new=2:0:+160M --partition-guid="2:$peer_data" \
    --new=3:0:+32M --partition-guid="3:$peer_release" "$work/peer.img" >/dev/null
site_start=$(LC_ALL=C sgdisk --info=3 "$work/primary.img" | awk '/^First sector:/ { print $3 }')
[[ $site_start =~ ^[0-9]+$ ]]
truncate -s 64M "$work/site.img"
mformat -i "$work/site.img" -F ::
printf 'NVMe site fixture\n' >"$work/CHECK.TXT"
mcopy -i "$work/site.img" "$work/CHECK.TXT" ::CHECK.TXT
dd if="$work/site.img" of="$work/primary.img" bs=512 seek="$site_start" conv=notrunc,sparse status=none

python3 -I tools/bundle.py "$work/release.img" --rootfs "$work/root" --manifest "$work/manifest.toml" >/dev/null
ssh-keygen -q -Y sign -f "$keys/release" -n wsos-release "$work/release.img"
if [[ ${NVME_PLATFORM_PREPARE_ONLY:-0} == 1 ]]; then
    cp "$work/manifest.toml" "$work/second.toml"
    printf '\n# Second release for rollback.\n' >>"$work/second.toml"
    python3 -I tools/bundle.py "$work/second.img" --rootfs "$work/root" --manifest "$work/second.toml" >/dev/null
    ssh-keygen -q -Y sign -f "$keys/release" -n wsos-release "$work/second.img"
    install -m 600 "$keys/client" "$work/client"
    printf '%s\n' "$work"
    exit 0
fi
boot() {
    log=$work/$1.log
    shift
    env FIRMWARE=uefi BOOT_BUS=nvme MACHINE=q35 MEMORY=1G HOST_PORT="$host_port" DISK= \
        "$@" tools/qemu.sh </dev/null >"$log" 2>&1 &
    vm=$!
}
marker() {
    for ((i=0; i<600; i++)); do
        [[ -f $log ]] && grep -Fq "$1" "$log" && return
        kill -0 "$vm" 2>/dev/null || break
        sleep .1
    done
    echo "missing '$1' in $log" >&2
    return 1
}
metrics() {
    for ((i=0; i<100; i++)); do
        if curl --max-time 2 -fsS "$url/metrics" >"$work/metrics" 2>/dev/null \
            && grep -Fxq "$1" "$work/metrics"; then
            return
        fi
        sleep .1
    done
    echo "missing metric '$1' in $work/metrics" >&2
    return 1
}
console() {
    timeout 45 ssh -F /dev/null -p "$((host_port + 1))" -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes \
        -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@"
}

# Диск зеркала один: записи придержаны, счётчик загрузок не сохранить, и программы
# ждали бы минуту. Команда их запускает, хотя сама отвечает отказом.
alone() {
    marker 'ssh HOST boot clear starts them now'
    if console boot clear >"$work/clear"; then
        echo "FAIL: boot clear with one mirror member: $(cat "$work/clear")" >&2
        return 1
    fi
}

boot pair IMG="$work/primary.img" BOOT_PEER="$work/peer.img"
marker 'nvme platform: fsync ok'
if [[ -n $features ]]; then
    marker 'NVMe IRQ from BSP user mode acknowledged'
fi
marker '2 of 2 members in sync'
marker 'content from NVMe disk'
[[ $(curl --max-time 5 -fsS "$url/check.txt") == 'NVMe site fixture' ]]
metrics 'nvme_smart_ok{pci="00:08.0"} 1'
metrics 'nvme_smart_ok{pci="00:0b.0"} 1'
metrics 'vol_mirror_members 2'
marker 'NVMe releases mirror in sync'
cat "$work/release.img.sig" "$work/release.img" | console release set | tee "$work/release-set.log"
grep -q 'stored' "$work/release-set.log"
stop

boot peer IMG="$work/peer.img" BOOT_PEER= BOOT_NVME_ADDR=0x0b BOOT_NVME_SERIAL=WSOS-BOOT-PEER
alone
marker 'nvme platform: restored'
marker 'signature ok'
metrics 'vol_mirror_members 1'
stop

boot primary IMG="$work/primary.img" BOOT_PEER=
alone
marker 'nvme platform: restored'
marker 'signature ok'
metrics 'vol_mirror_members 1'
echo "ok   NVMe UEFI, GPT, SMART, site, mirrored releases and data failover ($work)"
