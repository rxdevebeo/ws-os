#!/usr/bin/env bash
# Метка формата данных (О9) в QEMU:
#   - образ без data_format: метки на томе нет;
#   - выпуск A с data_format = 1: после подтверждения на томе 1;
#   - выпуск B с data_format = 2: после подтверждения на томе 2;
#   - откат к A (release rollback) — отказ сразу, с понятной ошибкой и
#     записью в журнале: заголовок диска выпусков помнит data_format слота;
#   - release set выпуска с data_format = 1 — отказ;
#   - выпуск E с release_epoch = 2: после подтверждения эпоха 2 на томе;
#     откат к B (тот же data_format, эпохи нет) — отказ сразу, release set
#     выпуска без эпохи — отказ.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
source tools/qemu-server.sh

cargo build -q -p wsos-userland --target x86_64-unknown-none --release --target-dir "$WSOS_TARGET_DIR"
hello=$WSOS_TARGET_DIR/x86_64-unknown-none/release/hello

work=out/test-format
secrets=$work/secrets
keys=$work/ssh
rm -rf "$work" out/test-format.log.boot*
mkdir -p "$secrets/audit" "$secrets/release" "$keys" "$work/app/bin"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C owner -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
python3 -c 'import secrets; print(secrets.token_hex(32))' >"$secrets/audit/key"
ssh-keygen -q -t ed25519 -N "" -C release -f "$work/release"
cp "$work/release.pub" "$secrets/release/ed25519.pub"
truncate -s 160M "$work/data.img"
truncate -s 64M "$work/releases.img"
cp "$hello" "$work/app/bin/hello"

manifest() { # ИМЯ [ФОРМАТ [ЭПОХА]]
    {
        echo "volume = true"
        echo "audit = true"
        [[ -n ${2:-} ]] && echo "data_format = $2"
        [[ -n ${3:-} ]] && echo "release_epoch = $3"
        printf '\n[program.%s]\ncommand = ["/bin/hello"]\nprofile = "unrestricted"\nrestart = false\n' "$1"
    } >"$work/$1.toml"
}
manifest factory
manifest fa 1
manifest fb 2
manifest fold 1
manifest fe 2 2
manifest fnoep 2

export ROOTFS=$work/app SECRETS=$secrets MANIFEST=$work/factory.toml MEMORY=1G TIMEOUT=300 \
    DATA_DISK=$work/data.img RELEASE_DISK=$work/releases.img
trap 'kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
ssh_base=(-F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
    -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes)
console() { timeout 120 ssh "${ssh_base[@]}" -i "$keys/client" wsos@127.0.0.1 "$@"; }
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
    start_server format
}
reboot() {
    out=$(console reboot </dev/null) || fail "reboot: $out"
    retry 30 bash -c "! kill -0 $qemu 2>/dev/null" || fail "после reboot QEMU не остановился"
    boot
}
runs() { wait_log "user: $1\[[0-9]*\]: \(exited with code\|started at\)" 60; }
release() { # ИМЯ: собрать и подписать выпуск
    wsos_bundle "$work/$1.img" --rootfs "$work/app" --manifest "$work/$1.toml" >/dev/null
    rm -f "$work/$1.img.sig"
    ssh-keygen -q -Y sign -f "$work/release" -n wsos-release "$work/$1.img" </dev/null
}
store() { # ИМЯ: записать выпуск, перезагрузиться в него и подтвердить
    release "$1"
    out=$(cat "$work/$1.img.sig" "$work/$1.img" | console release set) || fail "release set $1: $out"
    reboot
    runs "$1" || fail "программа выпуска $1 не запущена: $(grep -a 'release\|apps' "$log")"
    out=$(console release confirm </dev/null) || fail "release confirm $1: $out"
}

boot
runs factory || fail "программа образа не запущена"
out=$(console release confirm </dev/null) || true
log_lacks "data format .* recorded" || fail "образ без data_format записал метку"
echo "ok   образ без data_format: метки нет"

store fa
wait_log "data format 1 recorded on the volume" 20 || fail "метка 1 не записана: $(grep -a apps "$log")"
store fb
wait_log "data format 2 recorded on the volume" 20 || fail "метка 2 не записана: $(grep -a apps "$log")"
echo "ok   выпуски с data_format 1 и 2: метка на томе растёт при подтверждении"

out=$(console release rollback </dev/null) && fail "откат к выпуску старше данных принят: $out"
grep -q "data_format 1 of this manifest is older than 2.*no rollback" <<<"$out" || fail "release rollback: $out"
wait_log "audit: [0-9]* [0-9]* [0-9]* data-format rollback refused" 10 || fail "отказ отката не в журнале"
echo "ok   откат к выпуску с data_format 1 после 2: отказ сразу, ошибка и запись в журнале"

out=$(console release cancel </dev/null) || true
release fold
out=$(cat "$work/fold.img.sig" "$work/fold.img" | console release set) && fail "выпуск старше данных записан: $out"
grep -q "older than 2 of the data on the volume" <<<"$out" || fail "release set fold: $out"
echo "ok   release set выпуска с data_format 1: отказ"

store fe
wait_log "release epoch 2 recorded on the volume" 20 || fail "эпоха 2 не записана: $(grep -a apps "$log")"
out=$(console release rollback </dev/null) && fail "откат к выпуску до эпохи принят: $out"
grep -q "release_epoch 0 of this manifest is below 2.*no rollback" <<<"$out" || fail "release rollback к fb: $out"
wait_log "audit: [0-9]* [0-9]* [0-9]* release-epoch rollback refused" 10 || fail "отказ отката по эпохе не в журнале"
out=$(console release cancel </dev/null) || true
release fnoep
out=$(cat "$work/fnoep.img.sig" "$work/fnoep.img" | console release set) && fail "выпуск без эпохи записан: $out"
grep -q "below 2 recorded on the volume" <<<"$out" || fail "release set fnoep: $out"
echo "ok   эпоха 2 после подтверждения: откат к выпуску без эпохи и release set такого — отказ"

log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
cat "$log".boot* "$log" >"$work/all.log"
grep -aq "EXCEPTION\|panicked" "$work/all.log" && fail "ошибка в логе ядра"
echo "ok   format: всё"
