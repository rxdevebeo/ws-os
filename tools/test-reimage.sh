#!/usr/bin/env bash
# Возврат доступа новым образом
# в QEMU: системный диск переписан, диски тома и выпусков — прежние.
#   - выпуски в слотах A и B, значение `env set`, секрет, ключ, добавленный с
#     консоли, и снимок тома — на месте, работает тот же выпуск;
#   - входит новый ключ образа, потерянный — нет;
#   - образ без ключа подписи выпусков: выпуски выключены, но слоты целы —
#     со следующим верным образом они снова работают.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
source tools/qemu-server.sh

hello=$WSOS_TARGET_DIR/x86_64-unknown-none/release/hello
cargo build -q -p wsos-userland --target x86_64-unknown-none --release --target-dir "$WSOS_TARGET_DIR"

mkdir -p out
work=$(mktemp -d out/test-reimage.XXXXXX)
keys=$(mktemp -d)
secrets=$keys/secrets
releases=$work/releases.img
cleanup() {
    if [[ -n ${qemu:-} ]]; then
        kill "$qemu" 2>/dev/null || true
        wait "$qemu" 2>/dev/null || true
    fi
    rm -rf "$keys"
}
trap cleanup EXIT
mkdir -p "$secrets/audit" "$secrets/release" "$secrets/ssh" "$secrets/vault" "$work/rootfs/bin" "$work/rel/bin"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
python3 -I tools/ssh-keys.py host-seed "$keys/host_ed25519" >"$secrets/ssh/host_ed25519"
export WSOS_SSH_DIR=$keys
for k in audit vault; do python3 -c 'import secrets; print(secrets.token_hex(32))' >"$secrets/$k/key"; done
ssh-keygen -q -t ed25519 -N "" -C release -f "$keys/release"
ssh-keygen -q -t ed25519 -N "" -C new -f "$keys/new"
ssh-keygen -q -t ed25519 -N "" -C colleague -f "$keys/colleague"
cp "$keys/release.pub" "$secrets/release/ed25519.pub"
truncate -s 160M "$releases" "$work/data.img"

cp "$hello" "$work/rootfs/bin/hello"
cp "$hello" "$work/rel/bin/hello"
for name in factory v2 v3; do
    cat >"$work/$name.toml" <<EOF
volume = true
audit = true

[program.$name]
command = ["/bin/hello"]
profile = "unrestricted"
restart = false
EOF
done
wsos_bundle "$work/v2.img" --rootfs "$work/rel" --manifest "$work/v2.toml" >/dev/null
wsos_bundle "$work/v3.img" --rootfs "$work/rel" --manifest "$work/v3.toml" >/dev/null
sign() { # sign КЛЮЧ ФАЙЛ → ФАЙЛ.КЛЮЧ.sig
    rm -f "$2.sig"
    ssh-keygen -q -Y sign -f "$keys/$1" -n wsos-release "$2" </dev/null
    mv "$2.sig" "$2.$1.sig"
}
sign release "$work/v2.img"
sign release "$work/v3.img"

export ROOTFS=$work/rootfs SECRETS=$secrets MANIFEST=$work/factory.toml MEMORY=1G TIMEOUT=300 RELEASE_DISK=$releases DATA_DISK=$work/data.img
key=client
console() {
    timeout 120 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/$key" wsos@127.0.0.1 "$@"
}
retry() {
    local n=$1
    shift
    for ((i = 0; i < n; i++)); do
        "$@" && return 0
        sleep 1
    done
    return 1
}
wait_log() { retry "$2" grep -aq "$1" "$log"; }
n=0
boot() {
    if [[ -n ${qemu:-} ]]; then
        kill $qemu 2>/dev/null || true
        wait $qemu 2>/dev/null || true
        cp "$log" "$log.boot$n"
    fi
    n=$((n + 1))
    start_server "reimage-${work##*.}"
    trap cleanup EXIT
}
reboot() {
    out=$(console reboot </dev/null) || fail "reboot: $out"
    retry 30 bash -c "! kill -0 $qemu 2>/dev/null" || fail "после reboot QEMU не остановился"
    boot
}
runs() { wait_log "user: $1\[[0-9]*\]: \(exited with code\|started at\)" 60; }
store() { # store ИМЯ КЛЮЧ: release set, вывод в $out
    out=$(cat "$work/$1.img.$2.sig" "$work/$1.img" | console release set)
}

boot
store v2 release || fail "release set v2: $out"
reboot
runs v2 || fail "v2 не запущен"
out=$(console release confirm </dev/null) || fail "release confirm v2: $out"
store v3 release || fail "release set v3: $out"
reboot
runs v3 || fail "v3 не запущен"
out=$(console release confirm </dev/null) || fail "release confirm v3: $out"
out=$(console key add "$(cat "$keys/colleague.pub")" </dev/null) || fail "key add: $out"
out=$(console env set v3 NOTE=kept </dev/null) || fail "env set: $out"
out=$(console volume snapshot keepme </dev/null) || fail "volume snapshot: $out"
slots=$(console release </dev/null | grep "^slot")
[[ $(wc -l <<<"$slots") == 2 ]] || fail "слоты: $slots"
echo "ok   до записи образа: выпуски в обоих слотах, действует v3"

# same — всё прежнее на месте, работает v3
same() {
    runs v3 || fail "$1: действующий выпуск не запущен: $(grep -a 'release' "$log" | tail -3)"
    out=$(console release </dev/null) || fail "$1: release: $out"
    [[ $(grep "^slot" <<<"$out") == "$slots" ]] || fail "$1: слоты изменились: $out, было: $slots"
    console env </dev/null | grep -q "NOTE .*kept" || fail "$1: значение env потеряно: $(console env </dev/null)"
    console volume snapshots </dev/null | grep -q keepme || fail "$1: снимка нет: $(console volume snapshots </dev/null)"
}

# Новый образ: другой ключ входа, тот же ключ подписи.
cp "$keys/new.pub" "$keys/authorized_keys"
boot
key=new
same "новый образ"
key=client
console version </dev/null >/dev/null 2>&1 && fail "потерянный ключ образа ещё входит"
key=colleague
console version </dev/null >/dev/null || fail "ключ, добавленный с консоли, не входит"
echo "ok   новый образ: входит новый ключ, потерянный — нет; выпуск, слоты, env, снимок и добавленный ключ на месте"

# Образ, в который забыли положить ключ подписи: программы образа, слоты целы.
mv "$secrets/release" "$work/release-off"
boot
key=new
runs factory || fail "образ без ключа подписи: программа образа не запущена"
out=$(console release </dev/null) || true
grep -q "releases are off" <<<"$out" || fail "образ без ключа подписи: $out"
mv "$work/release-off" "$secrets/release"
boot
same "снова верный образ"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
grep -aq "EXCEPTION\|panicked" "$log" "$log".boot* && fail "ошибка в логе ядра"
echo "ok   образ без ключа подписи выпуски не трогает: со следующим верным образом действует прежний выпуск"
