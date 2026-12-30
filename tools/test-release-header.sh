#!/usr/bin/env bash
# Заголовок диска выпусков при ошибках диска (tools/nbd-faults.py), в QEMU:
#   - отмена пробы записалась в блок 0, а в копию в последнем блоке — нет: ядро
#     повторяет запись копии;
#   - машина остановлена до повтора, а блок 0 при загрузке не читается: по
#     копии проба не начинается, и блок 0 с отменой не переписывается;
#   - зеркало выпусков на двух NVMe, один диск отказал: ответ на команду
#     говорит, что решение только на другом.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
source tools/qemu-server.sh

mkdir -p out
work=$(mktemp -d out/test-release-header.XXXXXX)
keys=$(mktemp -d)
nbd=
qemu=
cleanup() {
    for p in $qemu $nbd; do kill "$p" 2>/dev/null || true; done
    rm -rf "$keys"
}
trap cleanup EXIT
hello=$WSOS_TARGET_DIR/x86_64-unknown-none/release/hello
cargo build -q -p wsos-userland --target x86_64-unknown-none --release --target-dir "$WSOS_TARGET_DIR"
secrets=$keys/secrets
mkdir -p "$secrets/release" "$secrets/ssh" "$secrets/storage" "$work/root/bin"
cp "$hello" "$work/root/bin/hello"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
python3 -I tools/ssh-keys.py host-seed "$keys/host_ed25519" >"$secrets/ssh/host_ed25519"
export WSOS_SSH_DIR=$keys
ssh-keygen -q -t ed25519 -N "" -C release -f "$keys/release"
cp "$keys/release.pub" "$secrets/release/ed25519.pub"
for name in factory v2; do
    printf 'volume = true\n\n[program.%s]\ncommand = ["/bin/hello"]\nprofile = "unrestricted"\nrestart = false\n' $name >"$work/$name.toml"
done
wsos_bundle "$work/v2.img" --rootfs "$work/root" --manifest "$work/v2.toml" >/dev/null
ssh-keygen -q -Y sign -f "$keys/release" -n wsos-release "$work/v2.img" </dev/null
for disk in releases a b; do truncate -s 64M "$work/$disk.img"; done
truncate -s 160M "$work/data.img"
last=$(((64 << 20) - 4096))

nbd_port=$((HOST_PORT + 20))
faults=$work/faults
disk() { # disk ФАЙЛ — подключаемый диск с ошибками
    [[ -z $nbd ]] || { kill "$nbd" 2>/dev/null; wait "$nbd" 2>/dev/null || true; }
    : >"$faults"
    python3 -I tools/nbd-faults.py "$nbd_port" "$1" "$faults" >"$work/nbd.log" 2>&1 &
    nbd=$!
    for _ in {1..50}; do grep -q "nbd-faults: ready" "$work/nbd.log" && return; sleep .1; done
    fail "nbd-faults: $(tail -n1 "$work/nbd.log")"
}
stop() {
    kill "$qemu" 2>/dev/null || true
    wait "$qemu" 2>/dev/null || true
    qemu=
}
boot() {
    start_server "release-header-${work##*.}" "$@"
    trap cleanup EXIT
}
retry() { local n=$1 i; shift; for ((i = 0; i < n; i++)); do "$@" && return 0; sleep 1; done; return 1; }
wait_log() { retry "$2" grep -aq "$1" "$log"; }
console() {
    timeout 120 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@"
}
stored() { # пробный выпуск записан
    out=$(cat "$work/v2.img.sig" "$work/v2.img" | console release set) || fail "release set: $out"
    grep -q "signature ok" <<<"$out" || fail "release set: $out"
}
head_of() { dd if="$work/releases.img" bs=4096 skip=$(($1 / 4096)) count=1 status=none | sha256sum; }
trial_in() { # номер пробного слота в заголовке; 255 — нет
    od -An -tu1 -j $(($1 + 17)) -N 1 "$work/releases.img" | tr -d ' '
}

export ROOTFS=$work/root SECRETS=$secrets MANIFEST=$work/factory.toml MEMORY=512M TIMEOUT=180 DISK= DATA_DISK=$work/data.img
img=out/test-release-header-${work##*.}.img
disk "$work/releases.img"
export RELEASE_DISK=nbd://127.0.0.1:$nbd_port
boot
wait_log "user: factory" 60 || fail "образ не запустился"

# 1. Копия не записалась: повтор.
stored
echo "write $last" >"$faults"
out=$(console release cancel) || fail "release cancel: $out"
[[ $(trial_in 0) == 255 && $(trial_in "$last") == 0 ]] || fail "отмена: блок 0 $(trial_in 0), копия $(trial_in "$last")"
: >"$faults"
saved() { [[ $(head_of 0) == "$(head_of "$last")" ]]; }
retry 50 saved || fail "копия заголовка не дописана: $(grep -a 'release' "$log" | tail -3)"
echo "ok   копия заголовка: запись не удалась и повторена"

# 2. Машина остановлена до повтора, блок 0 не читается.
stored
echo "write $last" >"$faults"
out=$(console release cancel) || fail "release cancel: $out"
stop
before=$(head_of 0)
echo "first" >"$faults"
boot "$img"
wait_log "the trial release is not tried on this boot: block 0 is unreadable" 30 ||
    fail "сомнительная проба: $(grep -a 'release' "$log")"
wait_log "user: factory" 60 || fail "образ не запустился: $(grep -a 'release\|user' "$log")"
log_lacks "trial boot" || fail "отменённая проба началась: $(grep -a 'release' "$log")"
stop
[[ $(head_of 0) == "$before" ]] || fail "блок 0 с отменой переписан"
: >"$faults"
boot "$img"
wait_log "user: factory" 60 || fail "образ не запустился"
log_lacks "trial boot" || fail "отменённая проба началась после возврата диска"
stop
echo "ok   блок 0 не читается: по копии проба не начинается, отмена цела"

# 3. Пара дисков.
printf '*\nWSOS-A\n1\nformat\n' >"$secrets/storage/nvme-releases"
printf '*\nWSOS-B\n1\nformat\n' >"$secrets/storage/nvme-releases-mirror"
disk "$work/b.img"
cat >"$work/pair.sh" <<WRAP
#!/usr/bin/env bash
exec "\$@" -drive if=none,id=a,format=raw,file=$work/a.img -device nvme,drive=a,serial=WSOS-A \
    -drive if=none,id=b,format=raw,file=nbd://127.0.0.1:$nbd_port -device nvme,drive=b,serial=WSOS-B
WRAP
chmod +x "$work/pair.sh"
export RELEASE_DISK= MACHINE=q35 QEMU_WRAP=$work/pair.sh
boot
wait_log "NVMe releases mirror in sync" 60 || fail "пара не собралась: $(grep -a 'release' "$log")"
stored
! grep -q "one of the two release disks has failed" <<<"$out" || fail "целая пара названа неполной: $out"
echo write >"$faults"
out=$(console release cancel) || fail "release cancel при отказе одного диска: $out"
grep -q "one of the two release disks has failed: this change is only on the other one" <<<"$out" ||
    fail "ответ молчит об отказавшем диске: $out"
out=$(console release) || fail "release: $out"
grep -q "one of the two release disks has failed" <<<"$out" || fail "release молчит об отказавшем диске: $out"
stop
echo "ok   зеркало выпусков: отказ одного диска назван в ответе"
no_panic "$log" || fail "ошибка в логе ядра"
rm -rf "$work"
