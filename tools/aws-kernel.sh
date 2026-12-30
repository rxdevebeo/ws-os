#!/usr/bin/env bash
# Ядро из выпуска (kernel/src/chain.rs) на EC2: процессоры переходят от ядра
# образа к ядру выпуска. То же на Hetzner Cloud — tools/hetzner-kernel.sh.
#
#   tools/aws-kernel.sh [ТИП]   (по умолчанию t3.small — 2 процессора)
#
#   1. выпуск со своим ядром: перезагрузка в него, том цел, виден каждый
#      процессор;
#   2. принудительная остановка машины: снова то же ядро, выпуск подтверждён;
#   3. release set --live с тем же ядром: замена без перезагрузки.
# Все ресурсы стенда удаляются в конце, в том числе после ошибки; если на стенде
# уже что-то есть, скрипт не начинает. Ключи AWS — как у tools/aws.py.
set -euo pipefail
cd "$(dirname "$0")/.."
type=${1:-t3.small}
export PROFILE=${PROFILE:-release} PLATFORM=aws FIRMWARE=uefi
source tools/env.sh
aws() { PYTHONUTF8=1 python3 -I tools/aws.py "$@"; }
[[ $(aws list) == ничего ]] || { echo "на стенде AWS уже есть ресурсы: $(aws list)" >&2; exit 1; }
mkdir -p out/aws
work=$(mktemp -d "$PWD/out/aws/kernel.XXXXXX")
id=
cleanup() {
    rc=$?
    [[ -z $id ]] || aws console "$id" >"$work/last-com1.log" 2>/dev/null || true
    aws down || rc=1
    echo "журналы: $work"
    exit $rc
}
trap cleanup EXIT
say() { echo "[$(date +%T)] $*"; }
die() { echo "FAIL aws-kernel: $*" >&2; exit 1; }
remote() { # remote СЕКУНДЫ КОМАНДА… — консоль машины, stdin — от вызывающего
    timeout "$1" ssh -F /dev/null -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$work/ssh/known_hosts" \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=10 -i "$work/ssh/client" "wsos@$ip" "${@:2}"
}
console() { remote 120 "$@" </dev/null; }
app() { curl --silent --show-error --fail-with-body --max-time "${2:-60}" "http://$ip:3000$1"; }
cpus() { console metrics | metric_of cpus; }
alive() {
    for _ in $(seq 300); do
        app /volume 3 >/dev/null 2>&1 && return 0
        sleep 1
    done
    die "приложение не отвечает"
}
runs() { # runs СТРОКА release…
    local out want
    out=$(console release)
    for want in "$@"; do grep -q "$want" <<<"$out" || die "release: нет «$want»: $out"; done
}

# Ключи — только на этот стенд: образ с ними не секретен.
mkdir -p "$work/ssh" "$work/config/release" "$work/config/storage"
for key in ssh/host_ed25519 ssh/client release; do ssh-keygen -q -t ed25519 -N '' -C stand -f "$work/$key"; done
cp "$work/ssh/client.pub" "$work/ssh/authorized_keys"
echo "* $(cut -d' ' -f1,2 "$work/ssh/host_ed25519.pub")" >"$work/ssh/known_hosts"
cp "$work/release.pub" "$work/config/release/ed25519.pub"
printf 'allow\n' >"$work/config/release/kernel"
printf '*\nebs sdf\n1\nnew\n' >"$work/config/storage/nvme-data"
printf '*\nebs sdg\n1\nnew\n' >"$work/config/storage/nvme-releases"

BUN=${BUN_BIN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun} ROOTFS=$work/rootfs tools/bun-rootfs.sh >/dev/null
{ read -r base; read -r layer; } < <(tools/rootfs-layers.sh "$work/rootfs")
WSOS_SSH_DIR=$work/ssh OUT=$work/wsos.img ROOTFS=$work/rootfs MANIFEST=manifests/volume.toml SECRETS=$work/config \
    tools/build.sh >"$work/build-image.log" 2>&1 || die "сборка образа: $(tail -5 "$work/build-image.log")"
# Ядро выпуска — с другой фичей: иначе его не отличить от ядра образа.
env -u MANIFEST -u SECRETS WSOS_SSH_DIR="$work/none" FEATURES=short-trial OUT="$work/k.img" \
    tools/build.sh >"$work/build-kernel.log" 2>&1 || die "сборка ядра: $(tail -5 "$work/build-kernel.log")"
pack() { # pack ИМЯ СЛОЙ
    tools/wsos bundle "$work/$1.img" --rootfs "$2" --manifest manifests/volume.toml --base "$base" --kernel "$work/k.kernel" >/dev/null
    ssh-keygen -q -Y sign -f "$work/release" -n wsos-release "$work/$1.img" </dev/null
}
pack new "$layer"
cp -a "$layer" "$work/layer2"
echo 2 >"$work/layer2/app/second.txt"
pack second "$work/layer2"
kernel=$(sha256sum "$work/k.kernel" | cut -c1-16)
store() { # store ИМЯ [--live]: release set; база — только если её нет на машине
    local files=("$work/$1.img.sig" "$work/$1.img") out
    grep -q "^base $(sha256sum "$work/$1.img.base" | cut -c1-12) " <<<"$(console release)" || files+=("$work/$1.img.base")
    out=$(cat "${files[@]}" | remote 600 release set "${@:2}") || die "release set: $out"
    sed 's/^/    /' <<<"$out"
}

ami=$(aws upload "$work/wsos.img" "wsos-kernel-$(date -u +%Y%m%d-%H%M%S)")
gid=$(aws group 22 3000)
read -r id ip _ < <(AWS_EMPTY_DISKS="sdf sdg" aws launch "$ami" "$type" "$gid")
say "машина $id ($type), образ $ami"
alive
runs "^kernel: image (a release may bring its own)"
app /init >/dev/null || die "/init"
app "/insert?k=1" >/dev/null || die "/insert"
want=$(cpus)
say "с ядром образа процессоров $want"

store new
console reboot >/dev/null || die "reboot"
sleep 5
alive
runs "^running: slot A" "^kernel: $kernel from the release in slot A"
[[ $(app /check 120) == ok ]] || die "integrity_check"
[[ $(cpus) == "$want" ]] || die "с ядром выпуска процессоров $(cpus), а не $want"
say "ядро выпуска $kernel работает, процессоров $want, том цел"

read -r ip _ < <(aws restart "$id")
alive
runs "^kernel: $kernel from the release in slot A"
console release confirm >/dev/null 2>&1 || true
runs "^running: slot A$"
[[ $(cpus) == "$want" ]] || die "после остановки процессоров $(cpus), а не $want"
say "после принудительной остановки: то же ядро, процессоров $want, выпуск подтверждён"

store second --live
alive
runs "^running: slot B" "^kernel: $kernel "
[[ $(app /check 120) == ok ]] || die "integrity_check после --live"
say "--live: выпуск заменён без перезагрузки"
console log 400 | grep -a "smp\|chain\|cpu " | head -12 | sed 's/^/    /' || true
echo "ok   aws-kernel ($type)"
