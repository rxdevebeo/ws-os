#!/usr/bin/env bash
# Ядро из выпуска (kernel/src/chain.rs) на сервере Hetzner Cloud: там, в отличие
# от QEMU в tools/test-kernel-release.sh, машина сбрасывается сама, и откат от
# падающего ядра идёт без человека.
#
#   tools/hetzner-kernel.sh all    up, run и down (down — и при ошибке)
#   tools/hetzner-kernel.sh up     сервер, два диска по 10 ГБ и образ
#   tools/hetzner-kernel.sh run    выпуск с новым ядром: проба, сброс через API
#                                  посреди пробы, подтверждение; выпуск с ядром,
#                                  которое падает при старте, — возврат сам
#   tools/hetzner-kernel.sh down   удалить всё, что создал сценарий
#
# Ресурсы помечены wsos=kernel; сценарий трогает только их. Платно: CX23 и два
# диска — около 0,02 € за прогон. `down` обязателен. Переменные — как у
# tools/hetzner-recovery.sh (HETZNER_API_TOKEN, SSH_KEY, LOCATION, TYPES).
set -euo pipefail
cd "$(dirname "$0")/.."
export PROFILE=${PROFILE:-release}
stand=kernel app_js=volume.js app_manifest=manifests/volume.toml app_probe=/volume disks=2
source tools/env.sh
source tools/hetzner-stand.sh

prepare() { # ключ выпусков и разрешение ядер — в секреты образа
    mkdir -p "$work/secrets/release"
    [[ -f $work/release ]] || ssh-keygen -q -t ed25519 -N '' -C release -f "$work/release"
    cp "$work/release.pub" "$work/secrets/release/ed25519.pub"
    printf 'allow\n' >"$work/secrets/release/kernel"
}
build() { # build ИМЯ ФИЧИ: выпуск out/…/ИМЯ.img со своим ядром
    env -u MANIFEST -u SECRETS WSOS_SSH_DIR="$work/none" FEATURES="$2" FIRMWARE=bios OUT="$work/k-$1.img" \
        tools/build.sh >"$work/build-$1.txt" 2>&1 || die "сборка ядра: $(tail -3 "$work/build-$1.txt")"
    rm -f "$work/k-$1.img" "$work/$1.img.sig"
    tools/wsos bundle "$work/$1.img" --rootfs "$layer" --manifest "$app_manifest" --base "$base" \
        --kernel "$work/k-$1.kernel" >/dev/null
    ssh-keygen -q -Y sign -f "$work/release" -n wsos-release "$work/$1.img" </dev/null
}
store() { # store ИМЯ: release set; база — только если её нет на сервере
    local files=("$work/$1.img.sig" "$work/$1.img") out
    grep -q "^base $(sha256sum "$work/$1.img.base" | cut -c1-12) " <<<"$(console release)" || files+=("$work/$1.img.base")
    out=$(cat "${files[@]}" | timeout 600 ssh -F /dev/null -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$work/ssh/known_hosts" \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$work/ssh/client" "wsos@$ip" release set) || die "release set: $out"
    sed 's/^/    /' <<<"$out"
}
restart() {
    console reboot >/dev/null || die "reboot"
    sleep 5
    alive
}
short() { sha256sum "$work/k-$1.kernel" | cut -c1-16; }
runs() { # runs СТРОКА release…
    local out want
    out=$(console release)
    for want in "$@"; do grep -q "$want" <<<"$out" || die "release: нет «$want»: $out"; done
}

run() {
    local server t
    ip=$(address) || die "нет стенда: сначала up"
    server=$(ids servers)
    BUN=${BUN_BIN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun} ROOTFS=$work/rootfs tools/bun-rootfs.sh >/dev/null
    { read -r base; read -r layer; } < <(tools/rootfs-layers.sh "$work/rootfs")
    build new short-trial
    build broken early-panic-test
    runs "^kernel: image (a release may bring its own)"
    app /init >/dev/null || die "/init"
    app "/insert?k=1" >/dev/null || die "/insert"
    say "с ядром образа: вставка $(app '/bench?n=300' 120) мс, процессоров $(metric cpus)"

    store new
    t=$(date +%s%N)
    restart
    say "перезагрузка в ядро выпуска: $((($(date +%s%N) - t) / 1000000)) мс"
    runs "^running: slot A (trial boot 1 of 2" "^kernel: $(short new) from the release in slot A"
    [[ $(app /check 120) == ok ]] || die "integrity_check"
    say "с ядром выпуска: вставка $(app '/bench?n=300' 120) мс, процессоров $(metric cpus), ранних сбоев $(metric boot_early_failures)"
    hapi POST "/servers/$server/actions/reset" '{}' >/dev/null
    sleep 5
    alive
    runs "^running: slot A" "^kernel: $(short new) from the release in slot A"
    console release confirm >/dev/null 2>&1 || true
    runs "^running: slot A$"
    say "сброс через API посреди пробы: то же ядро, выпуск подтверждён"

    store broken
    t=$(date +%s)
    console reboot >/dev/null || die "reboot"
    sleep 5
    alive
    runs "^running: slot A$" "^kernel: $(short new) from the release in slot A"
    [[ $(app /check 120) == ok ]] || die "integrity_check"
    console log 400 | grep -a "in a row failed before\|was not confirmed" | sed 's/^/    /' || true
    say "падающее ядро: две пробы и возврат без человека за $(($(date +%s) - t)) с"
    echo "ok   hetzner-kernel"
}

case ${1:-} in
up) prepare; up ;;
run | down) "$1" ;;
all)
    trap down EXIT
    prepare
    up
    run
    ;;
*) sed -n '1d;/^#/!q;p' "$0"; exit 2 ;;
esac
