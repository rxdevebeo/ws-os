#!/usr/bin/env bash
# Подойдёт ли выпуск системе (manifest/src/needs.rs, contracts.rs) в QEMU:
#   - выпуск, которому нужна версия ОС новее, — отказ до записи, и незнакомый
#     ключ манифеста называется нехваткой версии, а не опечаткой;
#   - ядро выпуска с другим соглашением `chain` — отказ;
#   - эпоха безопасности: после подтверждённой загрузки ядра с эпохой 2 ядро с
#     эпохой 1 не записать, на него не откатиться, и к ядру образа — тоже;
#   - образ с эпохой 1 на том же томе программ не запускает, а ядро выпуска с
#     эпохой 1 (возвращён старый диск выпусков) управления не получает.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
source tools/qemu-server.sh
export WSOS_TEST_ROUTES=1 WSOS_TRUST_GATEWAY=1 PROFILE=${PROFILE:-release}

hello=$WSOS_TARGET_DIR/x86_64-unknown-none/release/hello
cargo build -q -p wsos-userland --target x86_64-unknown-none --release --target-dir "$WSOS_TARGET_DIR"
mkdir -p out
work=$(mktemp -d out/test-os-version.XXXXXX)
keys=$(mktemp -d)
cleanup() {
    if [[ -n ${qemu:-} ]]; then
        kill "$qemu" 2>/dev/null || true
        wait "$qemu" 2>/dev/null || true
    fi
    rm -rf "${keys:?}" "${work:?}"
}
trap cleanup EXIT
mkdir -p "$keys/secrets/release" "$work/root/bin"
for key in host_ed25519 client release; do ssh-keygen -q -t ed25519 -N '' -f "$keys/$key"; done
cp "$keys/client.pub" "$keys/authorized_keys"
cp "$keys/release.pub" "$keys/secrets/release/ed25519.pub"
echo allow >"$keys/secrets/release/kernel"
cp "$hello" "$work/root/bin/hello"
truncate -s 256M "$work/data.img" "$work/releases.img"
cat >"$work/app.toml" <<'EOF'
volume = true

[program.app]
command = ["/bin/hello"]
profile = "unrestricted"
restart = false
EOF
sed '1i wsos = "0.99"' "$work/app.toml" >"$work/later.toml"

kernel() { # kernel ИМЯ ЭПОХА
    env WSOS_SSH_DIR="$keys/none" WSOS_OS_EPOCH="$2" FEATURES=short-trial OUT="$work/k-$1.img" \
        tools/build.sh >"$work/build.txt" 2>&1 || { tail -20 "$work/build.txt"; exit 1; }
    rm -f "$work/k-$1.img"
}
kernel old 1
kernel fixed 2
bundle() { # bundle ИМЯ МАНИФЕСТ [КЛЮЧИ]
    wsos_bundle "$work/$1.img" --rootfs "$work/root" --manifest "$2" "${@:3}" >/dev/null
}
sign() { rm -f "$work/$1.img.sig"; ssh-keygen -q -Y sign -f "$keys/release" -n wsos-release "$work/$1.img" </dev/null; }
bundle old "$work/app.toml" --kernel "$work/k-old.kernel"
bundle fixed "$work/app.toml" --kernel "$work/k-fixed.kernel"
bundle plain "$work/app.toml"
bundle later "$work/later.toml"
# Правка разделов на месте, той же длины: соглашение ядра и незнакомый ключ,
# о котором сборка сказала бы «нужна 0.9».
python3 -I - "$work" <<'EOF'
import re, sys
work = sys.argv[1]
def edit(source, target, *changes):
    data = open(f"{work}/{source}.img", "rb").read()
    for old, new in changes:
        data, n = re.subn(old, new, data, count=1)
        assert n == 1, old
    open(f"{work}/{target}.img", "wb").write(data)
edit("old", "chain", (rb"\n?1 ([0-9a-f]{64})\0", rb"9 \1\0"))
edit("old", "key", (rb"wsos 0\.0\n", b"wsos 0.9\n"), (rb"volume = true\n", b"future = 1   \n"))
EOF
for name in old fixed plain later chain key; do sign "$name"; done

export WSOS_SSH_DIR=$keys ROOTFS=$work/root SECRETS=$keys/secrets MANIFEST=$work/app.toml MEMORY=1G CPU=max TIMEOUT=600 \
    FEATURES=short-trial WSOS_OS_EPOCH=1 DATA_DISK=$work/data.img RELEASE_DISK=$work/releases.img
console() {
    timeout 120 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
store() { # store ИМЯ [КЛЮЧИ]: ответ — в $out
    out=$(cat "$work/$1.img.sig" "$work/$1.img" | timeout 120 ssh -F /dev/null -p "$((HOST_PORT + 1))" \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes \
        -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 release set "${@:2}" 2>&1)
}
refused() { # refused ИМЯ ЧТО-В-ОТВЕТЕ [КЛЮЧИ]
    store "$1" "${@:3}" && fail "выпуск $1 записан: $out"
    grep -q "$2" <<<"$out" && grep -q "the release is not stored" <<<"$out" || fail "отказ выпуску $1: $out"
}
wait_log() {
    for ((i = 0; i < $2; i++)); do grep -aq "$1" "$log" && return; sleep 1; done
    return 1
}
boot() { start_server os-version "${1:-}"; trap cleanup EXIT; }
reboot() {
    out=$(console reboot) || fail "reboot: $out"
    timeout 60 tail --pid="$qemu" -f /dev/null || fail "после reboot QEMU не остановился"
    boot "$image"
}

boot
image=$work/image.img
cp out/test-os-version.img "$image"
wait_log "security epoch of WS-OS 1 recorded" 120 || fail "эпоха образа не записана: $(grep -a 'apps:\|boot:' "$log" | tail -4)"
refused later 'needs WS-OS 0.99 (the manifest asks for it: wsos)'
refused key 'needs WS-OS 0.9, this machine runs'
refused chain "needs loader ABI 9"
echo "ok   версия новее, незнакомый ключ и чужое соглашение ядра: отказ до записи с причиной"

store old || fail "ядро той же эпохи: $out"
reboot
out=$(console release confirm) || fail "release confirm: $out"
log_settled
cp "$work/releases.img" "$work/releases-old.img"
store fixed || fail "ядро с эпохой 2: $out"
reboot
wait_log "chain: starting kernel" 5 || fail "ядро выпуска не запущено"
grep -q '^security epoch: 2$' <<<"$(console version)" || fail "эпоха в version: $(console version)"
out=$(console release confirm) || fail "release confirm: $out"
wait_log "security epoch of WS-OS 2 recorded" 60 || fail "эпоха 2 не записана: $(grep -a 'apps:\|boot:' "$log" | tail -4)"
below="security epoch 1 of the kernel is below 2"
out=$(console release rollback 2>&1) && fail "откат на ядро прежней эпохи: $out"
grep -q "$below" <<<"$out" || fail "отказ в откате: $out"
refused old "$below"
refused plain "$below" --image-kernel
echo "ok   эпоха 2 подтверждена: ядро с эпохой 1 не записать, на него и к ядру образа не вернуться"

# Диска выпусков нет: ядро образа на томе с эпохой 2.
kill "$qemu"
wait "$qemu" 2>/dev/null || true
RELEASE_DISK='' WSOS_EXPECT_ERROR="$below" boot "$image"
wait_log "$below.*no programs started" 30 || fail "ядро образа запустило программы: $(grep -a 'apps:' "$log" | tail -4)"
grep -q "$below" <<<"$(console status)" || fail "status молчит: $(console status)"
echo "ok   образ с эпохой 1 на том же томе программ не запускает и говорит почему"

# Прежний диск выпусков, где подтверждён слот с ядром эпохи 1.
kill "$qemu"
wait "$qemu" 2>/dev/null || true
below="security epoch 1 of \(its\|the\) kernel is below 2"
RELEASE_DISK=$work/releases-old.img WSOS_EXPECT_ERROR="$below" boot "$image"
wait_log "release: ERROR: $below" 30 || fail "ядро выпуска эпохи 1 не отвергнуто: $(grep -a 'release:' "$log" | tail -4)"
grep -aq "chain: starting kernel" "$log" && fail "ядро выпуска эпохи 1 получило управление"
echo "ok   ядро выпуска с эпохой 1 на томе с эпохой 2 не запускается"
