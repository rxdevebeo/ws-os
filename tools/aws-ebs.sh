#!/usr/bin/env bash
# Диск EBS на EC2: /data, слоты
# выпусков и сайт на томе EBS, переживающем машину.
#
#   tools/aws-ebs.sh [ТИП]   (по умолчанию m7i-flex.large)
#
# 1. Диск данных собирается здесь (GPT: /data, выпуски, FAT32 с сайтом из
#    out/content.img) и становится снимком EBS. Образ WS-OS назначает роли
#    по имени устройства EBS (`*` / `ebs sdf`), а не по PCI-адресу и ID тома:
#    один AMI подходит любому тому, подключённому как /dev/sdf.
# 2. Машина A с этим томом: /data размечается, программа пишет файл и
#    fsync, сайт читается с EBS, по SSH ставится подписанный выпуск.
# 3. Машина A удаляется, том остаётся; машина B (тот же AMI) получает его
#    под /dev/sdf: файл на месте, выпуск загружен со слота с проверкой подписи.
#
# Ключи SSH и подписи выпусков — одноразовые, только на время прогона. Все
# ресурсы (машины, том, AMI, снимки, группа) удаляются в конце, в том числе
# после ошибки. Запускать из WSL или Linux; ключи AWS — как у tools/aws.py.
set -euo pipefail
cd "$(dirname "$0")/.."

type=${1:-m7i-flex.large}
port=$(awk '/HTTP_PORT:/ { gsub(";", ""); print $NF }' kernel/src/config.rs)
aws() { python3 -I tools/aws.py "$@"; }
mkdir -p out/aws
work=$(mktemp -d out/aws/ebs.XXXXXX)
known=$work/known_hosts
cleanup() {
    rc=$?
    [[ -n ${id:-} ]] && aws console "$id" >"$work/last-com1.log" 2>/dev/null || true
    LC_ALL=C.UTF-8 tools/aws-ena.sh down || rc=1
    rm -f "$work"/keys/{host_ed25519,client,release}{,.pub} "$work/keys/authorized_keys" "$work/config/ssh/host_ed25519"
    echo "журналы: $work"
    exit $rc
}
trap cleanup EXIT
set -E
trap 'echo "aws-ebs: ошибка в строке $LINENO: $BASH_COMMAND" >&2' ERR

data_guid=5f2b3c1e-8a4d-4c6b-9e21-0d7a6b3c4e51
site_guid=7c1d2e3f-4a5b-4c6d-8e9f-1a2b3c4d5e61
release_guid=9e8d7c6b-5a49-4382-a716-f5e4d3c2b171

# --- Образ WS-OS: роли дисков по имени EBS, программа проверки /data. ---
mkdir -p "$work/config/storage" "$work/config/ssh" "$work/config/release" "$work/root/bin" "$work/keys"
printf '*\nebs sdf\n1\nformat\ngpt %s\n' "$data_guid" >"$work/config/storage/nvme-data"
printf '*\nebs sdf\n1\nmount\ngpt %s\n' "$site_guid" >"$work/config/storage/nvme-site"
printf '*\nebs sdf\n1\nformat\ngpt %s\n' "$release_guid" >"$work/config/storage/nvme-releases"
for key in host_ed25519 client release; do
    ssh-keygen -q -t ed25519 -N '' -C "wsos-aws-ebs-$key" -f "$work/keys/$key"
done
cp "$work/keys/client.pub" "$work/keys/authorized_keys"
cp "$work/keys/release.pub" "$work/config/release/ed25519.pub"
python3 -I tools/ssh-keys.py host-seed "$work/keys/host_ed25519" >"$work/config/ssh/host_ed25519"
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
    const char path[] = "/data/ebs-check";
    unsigned char data = 0;
    long fd = call(2, (long)path, 0, 0);
    if (fd >= 0) {
        if (call(0, fd, (long)&data, 1) == 1 && data == 0xeb)
            MESSAGE("ebs check: restored\n");
    } else if (fd == -2) {
        fd = call(2, (long)path, 65, 0600);
        data = 0xeb;
        if (fd >= 0 && call(1, fd, (long)&data, 1) == 1 && call(74, fd, 0, 0) == 0)
            MESSAGE("ebs check: fsync ok\n");
    }
    call(60, 0, 0, 0);
    __builtin_unreachable();
}
EOF
${CC:-cc} -Os -fno-builtin -fno-stack-protector -nostdlib -static -no-pie -o "$work/root/bin/check" "$work/check.c"
[[ -f out/content.img ]] || tools/content.sh >/dev/null
WSOS_SSH_DIR=$work/keys WSOS_TEST_ROUTES=1 WSOS_TRUST_GATEWAY=0 PROFILE=release FIRMWARE=uefi \
    OUT="$work/wsos.img" ROOTFS="$work/root" MANIFEST="$work/manifest.toml" SECRETS="$work/config" \
    tools/build.sh >/dev/null

# Выпуск для слота: тот же корень и манифест, подписан одноразовым ключом.
python3 -I tools/bundle.py "$work/release.img" --rootfs "$work/root" --manifest "$work/manifest.toml" >/dev/null
ssh-keygen -q -Y sign -f "$work/keys/release" -n wsos-release "$work/release.img"

# --- Диск данных: GPT, сайт — FAT32 с файлами out/content.img. ---
truncate -s 2G "$work/data.img"
sgdisk --set-alignment=2048 --new=1:0:+1024M --partition-guid="1:$data_guid" \
    --new=2:0:+256M --partition-guid="2:$site_guid" \
    --new=3:0:+256M --partition-guid="3:$release_guid" "$work/data.img" >/dev/null
mkdir -p "$work/site"
mcopy -s -n -i out/content.img@@1M '::*' "$work/site/"
truncate -s 256M "$work/site.img"
mformat -i "$work/site.img" -F ::
mcopy -s -i "$work/site.img" "$work/site"/* ::
site_start=$(LC_ALL=C sgdisk --info=2 "$work/data.img" | awk '/^First sector:/ { print $3 }')
[[ $site_start =~ ^[0-9]+$ ]]
dd if="$work/site.img" of="$work/data.img" bs=512 seek="$site_start" conv=notrunc,sparse status=none
want=$(sha256sum "$work/site/BIG.BIN" | cut -c1-16)

name=wsos-ebs-$(date -u +%Y%m%d-%H%M%S)
ami=$(aws upload "$work/wsos.img" "$name")
snap=$(aws snapshot "$work/data.img" "$name-data")
gid=$(aws group 22 "$port")
echo "AMI $ami, снимок диска $snap"

# --- Проверки. ---
# COM1 на EC2 — последние 64 КиБ, строка metrics каждые 10 с вытесняет
# старое: вывод собирается в файл при каждом опросе.
com1() { aws console "$id" >>"$work/$id.com1" 2>/dev/null || true; }
marker() {
    for _ in $(seq 90); do
        com1
        grep -Fq -- "$1" "$work/$id.com1" && { echo "  есть: $1"; return 0; }
        sleep 10
    done
    echo "нет '$1' за 15 минут" >&2
    return 1
}
healthz() {
    for _ in $(seq 90); do
        curl -s --fail --max-time 3 -o /dev/null "http://$pub:$port/healthz" && return 0
        com1
        sleep 10
    done
    echo "нет ответа /healthz" >&2
    return 1
}
console() {
    timeout 120 ssh -F /dev/null -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$known" \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=10 \
        -i "$work/keys/client" "wsos@$pub" "$@"
}
site() {
    local got
    got=$(curl -s --fail --max-time 60 "http://$pub:$port/BIG.BIN" | sha256sum | cut -c1-16)
    [[ $got == "$want" ]] || { echo "BIG.BIN с EBS искажён: $got" >&2; return 1; }
    echo "  BIG.BIN с EBS цел"
}

echo "== машина A ($type) с новым томом"
read -r id pub _ vol < <(aws launch-disk "$ami" "$type" "$gid" "$snap")
echo "  $id $pub, том $vol"
healthz
marker "matches the configured disk"
marker "content from NVMe disk"
marker "ebs check: fsync ok"
site
cat "$work/release.img.sig" "$work/release.img" | console release set | tee "$work/release-set.log"
grep -q "stored" "$work/release-set.log"
com1
cp "$work/$id.com1" "$work/a.com1"
aws terminate "$id"

echo "== машина B ($type), том $vol от машины A"
read -r id pub _ < <(aws launch "$ami" "$type" "$gid")
echo "  $id $pub; подключение тома и перезапуск"
read -r pub _ < <(aws attach "$id" "$vol")
echo "  адрес после перезапуска: $pub"
healthz
marker "ebs check: restored"
marker "signature ok"
marker "content from NVMe disk"
site
grep -E "nvme|volume|release|site" "$work/$id.com1" | grep -v "metrics:" | sort -u | head -40
echo "ok   EBS: /data, сайт и слот выпусков на томе, переживающем машину ($type)"
