#!/usr/bin/env bash
# Заголовок диска выпусков при ошибках диска (tools/nbd-faults.py), в QEMU:
#   - отмена пробы записалась в блок 0, а в копию в последнем блоке — нет: ядро
#     повторяет запись копии;
#   - машина остановлена до повтора, а блок 0 при загрузке не читается: по
#     копии проба не начинается, и блок 0 с отменой не переписывается;
#   - зеркало выпусков на двух NVMe, один диск отказал: ответ на команду
#     говорит, что решение только на другом;
#   - заголовки пары одинаковы, а база цела только на первом диске: выпуск без
#     базы отклонён, с базой — записан на оба;
#   - на диске с более новым заголовком испорчен ключ в подписи выпуска: слот
#     восстановлен с отставшего диска.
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
mkdir -p "$work/base/bin" "$work/app/etc"
cp "$hello" "$work/base/bin/hello"
echo v3 >"$work/app/etc/marker"
wsos_bundle "$work/v3.img" --rootfs "$work/app" --manifest "$work/v2.toml" --base "$work/base" >/dev/null
for name in v2 v3; do ssh-keygen -q -Y sign -f "$keys/release" -n wsos-release "$work/$name.img" </dev/null; done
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

# 4. На втором диске пары испорчена база, отметка о ней осталась.
truncate -s 0 "$work/a.img" "$work/b.img"
truncate -s 64M "$work/a.img" "$work/b.img"
disk "$work/b.img"
boot
wait_log "NVMe releases mirror in sync" 60 || fail "новая пара не собралась: $(grep -a 'release' "$log")"
set_v3() { cat "$work/v3.img.sig" "$work/v3.img" "$@" | console release set; }
out=$(set_v3 "$work/v3.img.base") || fail "выпуск с базой: $out"
out=$(console release cancel) || fail "release cancel: $out"
out=$(set_v3) || fail "целая база на обоих дисках не принята: $out"
out=$(console release cancel) || fail "release cancel: $out"
stop
cmp "$work/a.img" "$work/b.img" || fail "диски пары разошлись"
python3 -I - "$work/b.img" "$(stat -c %s "$work/v3.img.base")" <<'EOF'
import os, sys
with open(sys.argv[1], "r+b") as f:
    slot = (os.fstat(f.fileno()).st_size // 4096 - 1) // 2
    at = (1 + slot - -(-int(sys.argv[2]) // 4096)) * 4096  # база — в конце слота A
    f.seek(at)
    byte = f.read(1)[0]
    assert byte, "здесь не база"
    f.seek(at)
    f.write(bytes([byte ^ 255]))
EOF
disk "$work/b.img"
boot
wait_log "NVMe releases mirror in sync" 60 || fail "пара с испорченной базой не собралась: $(grep -a 'release' "$log")"
out=$(set_v3) && fail "выпуск принят, хотя на втором диске база испорчена: $out"
grep -q "is not on the server" <<<"$out" || fail "испорченная база на втором диске: $out"
wait_log "is not whole on the disk (bad checksum): it must be sent again" 10 || fail "порча базы не названа: $(grep -a 'release' "$log")"
out=$(set_v3 "$work/v3.img.base") || fail "выпуск с базой после порчи: $out"
stop
cmp "$work/a.img" "$work/b.img" || fail "база записана не на оба диска"
echo "ok   зеркало выпусков: база, испорченная на одном диске, не считается сохранённой"

# 5. Отставший диск цел, а на новом испорчен ключ в подписи.
heads() { # heads ОТКУДА КУДА — оба блока заголовка
    local at
    for at in 0 $((last / 4096)); do dd if="$1" of="$2" bs=4096 skip="$at" seek="$at" count=1 conv=notrunc status=none; done
}
heads "$work/b.img" "$work/old.heads"
disk "$work/b.img"
boot
wait_log "trial boot" 60 || fail "проба не началась: $(grep -a 'release' "$log")"
wait_log "user: v2" 60 || fail "проба не запустилась: $(grep -a 'release\|user' "$log")"
stop
heads "$work/old.heads" "$work/b.img"
cmp -s "$work/a.img" "$work/b.img" && fail "заголовки пары не разошлись"
signature() { dd if="$1" bs=4096 skip=1 count=1 status=none | sha256sum; }
whole=$(signature "$work/b.img")
[[ $(signature "$work/a.img") == "$whole" ]] || fail "подписи пары разошлись до порчи"
python3 -I - "$work/a.img" <<'EOF'
import base64, sys
with open(sys.argv[1], "r+b") as f:
    f.seek(4096)  # подпись — первый блок слота A
    text = f.read(4096).rstrip(b"\0")
    head, tail = b"-----BEGIN SSH SIGNATURE-----", b"-----END SSH SIGNATURE-----"
    blob = bytearray(base64.b64decode(text.split(head)[1].split(tail)[0]))
    key = blob.index(b"ssh-ed25519") + 11 + 4
    blob[key + 5] ^= 1
    data = base64.b64encode(blob)
    lines = [data[i:i + 70] for i in range(0, len(data), 70)]
    f.seek(4096)
    f.write(b"\n".join([head, *lines, tail, b""]).ljust(4096, b"\0"))
EOF
[[ $(signature "$work/a.img") != "$whole" ]] || fail "подпись не испорчена"
disk "$work/b.img"
boot
wait_log "NVMe releases mirror in sync" 60 || fail "пара с испорченной подписью не собралась: $(grep -a 'release' "$log")"
log_has "a damaged slot is mended from the other release disk" || fail "порча подписи не замечена: $(grep -a 'release' "$log")"
stop
[[ $(signature "$work/a.img") == "$whole" && $(signature "$work/b.img") == "$whole" ]] || fail "подпись не восстановлена на обоих дисках"
echo "ok   зеркало выпусков: испорченный ключ в подписи не считается целым слотом"
no_panic "$log" || fail "ошибка в логе ядра"
rm -rf "$work"
