#!/usr/bin/env bash
# Подписанные выпуски в слотах (kernel/src/release.rs) в QEMU: образ
# («заводской») несёт ключ release/ed25519.pub, третий диск — пустой, ядро
# размечает его под два слота.
#   - release set: подпись ssh-keygen -Y sign -n wsos-release и контейнер
#     wsos bundle одним потоком stdin; после reboot — пробная загрузка
#     выпуска (его манифест и программы, секреты — образа), release_slot 1;
#   - две пробные загрузки без подтверждения (QEMU убит) — третья на образе;
#   - release confirm — выпуск действующий и после перезагрузки;
#   - чужой ключ, чужое пространство имён, не контейнер — не записываются;
#   - испорченный на диске слот: подпись не сходится, слот отброшен, образ.
# DATA_BUS=scsi: том и выпуски — LUN одного контроллера virtio-scsi (как тома
# Hetzner Cloud, общая очередь); заводская программа — SQLite на томе
# (userland/js/volume.js), и большой выпуск (8 МиБ) пишется в слот, пока
# программа без остановки фиксирует вставки.
# DATA_BUS=nvme: тот же сценарий с NSID 1 и 2 одного NVMe-контроллера.
# SLOTS_FRAGMENTED=1: ядро с frag-test дробит память перед чтением слота
# (непрерывно остаётся 6 МиБ), выпуск v2 несёт 16 МиБ данных — он должен
# загрузиться из разрозненных кадров (memory::map_scattered).
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
source tools/qemu-server.sh

hello=${SLOTS_TEST_HELLO:-$WSOS_TARGET_DIR/x86_64-unknown-none/release/hello}
if [[ -z ${SLOTS_TEST_HELLO:-} ]]; then
    cargo build -q -p wsos-userland --target x86_64-unknown-none --release --target-dir "$WSOS_TARGET_DIR"
fi

mkdir -p out
work=$(mktemp -d out/test-slots.XXXXXX)
keys=$(mktemp -d)
secrets=$keys/secrets
data=$work/data.img
releases=$work/releases.img
cleanup() {
    if [[ -n ${qemu:-} ]]; then
        kill "$qemu" 2>/dev/null || true
        wait "$qemu" 2>/dev/null || true
    fi
    rm -rf "$keys"
}
trap cleanup EXIT
mkdir -p "$secrets/audit" "$secrets/release" "$secrets/ssh" "$work/rootfs/bin" "$work/rel/bin"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
if [[ -n ${SLOTS_TEST_CLIENT:-} ]]; then
    install -m 600 "$SLOTS_TEST_CLIENT" "$keys/client"
    ssh-keygen -y -f "$keys/client" >"$keys/client.pub"
else
    ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
fi
cp "$keys/client.pub" "$keys/authorized_keys"
python3 -I tools/ssh-keys.py host-seed "$keys/host_ed25519" >"$secrets/ssh/host_ed25519"
export WSOS_SSH_DIR=$keys
python3 -c 'import secrets; print(secrets.token_hex(32))' >"$secrets/audit/key"
ssh-keygen -q -t ed25519 -N "" -C release -f "$keys/release"
ssh-keygen -q -t ed25519 -N "" -C other -f "$keys/other"
cp "$keys/release.pub" "$secrets/release/ed25519.pub"
truncate -s 160M "$data"
truncate -s 160M "$releases"

shared=0
[[ ${DATA_BUS:-blk} == scsi || ${DATA_BUS:-blk} == nvme ]] && shared=1
if [[ ${DATA_BUS:-blk} == nvme ]]; then
    mkdir -p "$secrets/storage"
    printf '00:09.0\nWSOS-DATA\n1\nformat\n' >"$secrets/storage/nvme-data"
    printf '00:09.0\nWSOS-DATA\n2\nformat\n' >"$secrets/storage/nvme-releases"
fi
cp "$hello" "$work/rel/bin/hello"
if [[ ${SLOTS_FRAGMENTED:-0} == 1 ]]; then
    head -c $((16 << 20)) /dev/urandom >"$work/rel/bin/blob"
    export FEATURES=${FEATURES:+$FEATURES,}frag-test
fi
cat >"$work/v2.toml" <<'EOF'
volume = true
audit = true

[program.v2]
command = ["/bin/hello"]
profile = "unrestricted"
restart = false
EOF
if ((shared)); then
    # Образ здесь без unrestricted, и такой выпуск ядро не примет.
    sed -i 's/^profile = "unrestricted"/profile = "bun"/' "$work/v2.toml"
    BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
    [[ -x $BUN ]] || { echo "skip slots (${DATA_BUS}): нет $BUN"; exit 0; }
    rootfs=$(BUN=$BUN ROOTFS="$keys/bun-rootfs" tools/bun-rootfs.sh)
    cat >"$work/factory.toml" <<'EOF'
volume = true
audit = true

[program.factory]
command = ["/bin/bun", "/app/volume.js"]
profile = "bun"
file_locks = true
port = 3000
EOF
    export MEMORY=2G CPU=max APP_PORT=3000
    mkdir -p "$work/big/bin"
    cp "$hello" "$work/big/bin/hello"
    head -c $((8 << 20)) /dev/urandom >"$work/big/bin/blob"
    wsos_bundle "$work/big.img" --rootfs "$work/big" --manifest "$work/v2.toml" >/dev/null
else
    cp "$hello" "$work/rootfs/bin/hello"
    sed 's/program.v2/program.factory/' "$work/v2.toml" >"$work/factory.toml"
fi
wsos_bundle "$work/v2.img" --rootfs "$work/rel" --manifest "$work/v2.toml" >/dev/null
sign() { # sign КЛЮЧ ПРОСТРАНСТВО ФАЙЛ
    rm -f "$3.sig"
    ssh-keygen -q -Y sign -f "$1" -n "$2" "$3" </dev/null
}
sign "$keys/release" wsos-release "$work/v2.img"

export ROOTFS=${rootfs:-$work/rootfs} SECRETS=$secrets MANIFEST=$work/factory.toml MEMORY=${MEMORY:-1G} TIMEOUT=300 DATA_DISK=$data RELEASE_DISK=$releases
prebuilt=
if [[ -n ${SLOTS_TEST_KERNEL:-} ]]; then
    prebuilt=$work/factory.img
    wsos_bundle "$work/factory.ramdisk" --rootfs "$ROOTFS" --secrets "$SECRETS" --manifest "$MANIFEST" >/dev/null
    "${SLOTS_TEST_IMAGE_TOOL:?set SLOTS_TEST_IMAGE_TOOL}" --bios "$SLOTS_TEST_KERNEL" "$prebuilt" "$work/factory.ramdisk"
    export FIRMWARE=bios DISK=
fi
console() {
    timeout 120 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@"
}
retry() { # retry СЕКУНД КОМАНДА…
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
boot() { # новая загрузка; прежний лог — в $log.bootN
    if [[ -n ${qemu:-} ]]; then
        kill $qemu 2>/dev/null || true
        wait $qemu 2>/dev/null || true
        cp "$log" "$log.boot$n"
    fi
    n=$((n + 1))
    start_server "slots-${work##*.}" "$prebuilt"
    trap cleanup EXIT
}
reboot() { # перезагрузка с консоли: QEMU с -no-reboot завершается сам
    out=$(console reboot </dev/null) || fail "reboot: $out"
    retry 30 bash -c "! kill -0 $qemu 2>/dev/null" || fail "после reboot QEMU не остановился"
    boot
}
runs() { wait_log "user: $1\[[0-9]*\]: \(exited with code\|started at\)" 60; }

boot
wait_log "release: .*: blank disk formatted for releases, 2 slots of 79 MiB" 30 \
    || fail "диск выпусков не размечен: $(grep -a 'release' "$log")"
wait_log "release: .*no release in effect: image bundle" 10 || fail "без выпуска не образ: $(grep -a 'release' "$log")"
runs factory || fail "программа образа не запущена"
[[ $(metric release_slot) == 0 ]] || fail "release_slot $(metric release_slot)"
out=$(console release </dev/null) || fail "release: $out"
grep -q "running: image bundle" <<<"$out" && grep -q "slot A: empty" <<<"$out" || fail "release: $out"
echo "ok   образ с ключом выпусков: пустой диск размечен (2 слота), работает образ"

# Отказы: подписи нет, чужой ключ, чужое пространство имён, не контейнер.
out=$(console release set <"$work/v2.img") && fail "выпуск без подписи принят: $out"
grep -q "must start with the signature" <<<"$out" || fail "без подписи: $out"
cp "$work/v2.img" "$work/other.img"
sign "$keys/other" wsos-release "$work/other.img"
out=$(cat "$work/other.img.sig" "$work/other.img" | console release set) && fail "чужой ключ принят: $out"
grep -q "signed by another key" <<<"$out" || fail "чужой ключ: $out"
cp "$work/v2.img" "$work/file.img"
sign "$keys/release" file "$work/file.img"
out=$(cat "$work/file.img.sig" "$work/file.img" | console release set) && fail "пространство имён file принято: $out"
grep -q "namespace is not wsos-release" <<<"$out" || fail "пространство имён: $out"
head -c 100000 /dev/urandom >"$work/junk.img"
sign "$keys/release" wsos-release "$work/junk.img"
out=$(cat "$work/junk.img.sig" "$work/junk.img" | console release set) && fail "не контейнер принят: $out"
grep -q "not a WS-OS bundle" <<<"$out" || fail "не контейнер: $out"
out=$(cat "$work/v2.img.sig" "$work/v2.img" | head -c 20000 | console release set) && fail "обрезанный выпуск принят: $out"
grep -q "release cut short" <<<"$out" || fail "обрезанный выпуск: $out"
# Подпись длиннее блока слота (раньше — паника ядра при копировании в блок).
out=$({ echo "-----BEGIN SSH SIGNATURE-----"; head -c 5000 /dev/zero | tr '\0' A; echo; echo "-----END SSH SIGNATURE-----"; cat "$work/v2.img"; } |
    console release set) && fail "длинная подпись принята: $out"
grep -q "signature does not fit in the slot block (4096 bytes)" <<<"$out" || fail "длинная подпись: $out"
out=$(console release </dev/null)
grep -q "slot A: empty" <<<"$out" || fail "после отказов слот не пуст: $out"
echo "ok   не записаны: без подписи, чужой ключ, пространство имён file, не контейнер, обрезанный, подпись длиннее блока"

if ((shared)); then
    # Запись слота (синхронные запросы) и фиксации тома (асинхронные) — в
    # одной очереди контроллера.
    app=http://127.0.0.1:$((HOST_PORT + 2))
    retry 60 curl -sf --max-time 5 "$app/init" >/dev/null || fail "программа на томе не ответила"
    curl -s --max-time 900 "$app/burst?from=1" >/dev/null 2>&1 &
    burst=$!
    sleep 3
    sign "$keys/release" wsos-release "$work/big.img"
    start=$(date +%s)
    out=$(cat "$work/big.img.sig" "$work/big.img" | timeout 600 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 release set) ||
        fail "большой выпуск во время фиксаций тома: $out"
    secs=$(($(date +%s) - start))
    grep -q "stored in slot A, signature ok" <<<"$out" || fail "большой выпуск: $out"
    kill $burst 2>/dev/null || true
    wait $burst 2>/dev/null || true
    commits=$(metric vol_commits)
    [[ $(metric vol_errors) == 0 ]] || fail "vol_errors $(metric vol_errors)"
    check=$(curl -s --max-time 30 "$app/check" 2>&1) || true
    grep -q ok <<<"$check" || fail "integrity_check после записи слота: $check"
    big=$(sed -n 's/^release \([0-9a-f]*\) .*stored in slot A.*/\1/p' <<<"$out")
    # Загрузка с него: подпись проверяется заново по прочитанному с диска —
    # так видна порча записи (на сервере — первые 8 байт блоков).
    reboot
    wait_log "release: slot A: release $big, trial boot 1 of 2 ([0-9]* KiB), signature ok" 120 ||
        fail "большой выпуск не загрузился: $(grep -a 'release' "$log")"
    out=$(console release cancel </dev/null) || fail "release cancel: $out"
    echo "ok   общий контроллер $DATA_BUS: выпуск $(($(stat -c %s "$work/big.img") >> 20)) МиБ записан за $secs с, пока шли фиксации тома (vol_commits $commits, ошибок 0, integrity ok); загрузка с него — подпись сошлась"
fi

out=$(cat "$work/v2.img.sig" "$work/v2.img" | console release set) || fail "release set: $out"
grep -q "stored in slot A, signature ok" <<<"$out" || fail "release set: $out"
id=$(sed -n 's/^release \([0-9a-f]*\) .*stored in slot A.*/\1/p' <<<"$out")
[[ -n $id ]] || fail "нет id выпуска: $out"
out=$(console release </dev/null)
grep -q "slot A: $id sha256 [0-9a-f]\{16\} .* trial" <<<"$out" || fail "release после set: $out"
echo "ok   release set: выпуск $id в слоте A, подпись ядро проверило при записи"

reboot
wait_log "release: slot A: release $id, trial boot 1 of 2 ([0-9]* KiB), signature ok" 30 || fail "нет пробной загрузки: $(grep -a 'release' "$log")"
runs v2 || fail "программа выпуска не запущена"
log_lacks "user: factory\[" || fail "на выпуске запущена программа образа"
[[ $(metric release_slot) == 1 ]] || fail "release_slot $(metric release_slot)"
if [[ ${SLOTS_FRAGMENTED:-0} == 1 ]]; then
    log_has "frag-test: memory fragmented" || fail "нет дробления памяти frag-test"
    echo "ok   память раздроблена (непрерывно 6 МиБ): выпуск $(($(stat -c %s "$work/v2.img") >> 20)) МиБ загружен из разрозненных кадров"
fi
out=$(console release </dev/null)
grep -q "running: slot A (trial boot 1 of 2; release confirm)" <<<"$out" || fail "release: $out"
# Слот идущей пробы не переписывается: confirm сделал бы действующим выпуск,
# который ни разу не загружался.
out=$(cat "$work/v2.img.sig" "$work/v2.img" | console release set) && fail "запись в слот пробы принята: $out"
grep -q "slot A is on its trial boot" <<<"$out" || fail "запись в слот пробы: $out"
boot
wait_log "release: slot A: release $id, trial boot 2 of 2" 30 || fail "нет второй пробной: $(grep -a 'release' "$log")"
boot
wait_log "release: WARNING: release $id in slot A was not confirmed in 2 boots: back to the image" 30 \
    || fail "нет отката: $(grep -a 'release' "$log")"
runs factory || fail "после отката не работает образ"
[[ $(metric release_slot) == 0 ]] || fail "после отката release_slot $(metric release_slot)"
echo "ok   две пробные загрузки без подтверждения (программа v2 выпуска), третья — снова образ"

# Обрыв и порча по дороге прежний выпуск слота не стирают (аудит 2026-12-21, П-5).
slot_a=$(console release </dev/null | grep "slot A:")
grep -q "slot A: $id " <<<"$slot_a" || fail "в слоте A нет $id: $slot_a"
size=$(stat -c %s "$work/v2.img")
out=$(cat "$work/v2.img.sig" "$work/v2.img" | head -c $((size / 2)) | console release set) && fail "обрезанный выпуск принят: $out"
grep -q "release cut short" <<<"$out" || fail "обрезанный выпуск: $out"
cp "$work/v2.img" "$work/bad.img"
printf 'x' | dd of="$work/bad.img" bs=1 seek=$((size - 100)) conv=notrunc status=none
out=$(cat "$work/v2.img.sig" "$work/bad.img" | console release set) && fail "испорченный выпуск принят: $out"
grep -q "the release is not stored" <<<"$out" || fail "испорченный выпуск: $out"
[[ $(console release </dev/null | grep "slot A:") == "$slot_a" ]] || fail "отказ стёр слот A: $(console release </dev/null)"
echo "ok   оборванный и испорченный выпуск слот отката не стёрли"

out=$(cat "$work/v2.img.sig" "$work/v2.img" | console release set) || fail "release set: $out"
reboot
wait_log "release: slot A: release $id, trial boot 1 of 2" 30 || fail "нет пробной загрузки: $(grep -a 'release' "$log")"
out=$(console release confirm </dev/null) || fail "release confirm: $out"
grep -q "release $id in slot A confirmed: it is in effect" <<<"$out" || fail "release confirm: $out"
out=$(console release </dev/null)
grep -q "slot A: $id .* active" <<<"$out" || fail "release после confirm: $out"
out=$(console release confirm </dev/null) && fail "повторный confirm: $out"
wait_log "audit: [0-9]* [0-9]* [0-9]* release confirmed $id sha256 [0-9a-f]* in slot A" 10 || fail "подтверждение не в журнале"
boot
wait_log "release: slot A: release $id ([0-9]* KiB), signature ok" 30 || fail "действующий выпуск не загружен: $(grep -a 'release' "$log")"
log_lacks "trial boot" || fail "подтверждённый выпуск снова пробный"
runs v2 || fail "программа выпуска не запущена"
echo "ok   release confirm: выпуск действующий, после перезагрузки — без пробы"

# Порча заголовка (О8, QEMU остановлен): блок 0 затёрт — загрузка по копии
# в последнем блоке диска, действующий выпуск тот же; запись заголовка при
# загрузке восстанавливает блок 0.
kill $qemu
wait $qemu 2>/dev/null || true
head -c 4096 /dev/urandom | dd of="$releases" bs=4096 seek=0 conv=notrunc status=none
cp "$log" "$log.boot$n"
qemu=
boot
wait_log "release: WARNING: .*release header damaged, using its copy in the last block" 30 || fail "копия заголовка не взята: $(grep -a 'release' "$log")"
wait_log "release: slot A: release $id ([0-9]* KiB), signature ok" 30 || fail "по копии заголовка выпуск не загружен: $(grep -a 'release' "$log")"
runs v2 || fail "по копии заголовка программа выпуска не запущена"
[[ $(head -c 8 "$releases") == WSOSREL1 ]] || fail "блок 0 заголовка не восстановлен"
echo "ok   испорченный блок 0 заголовка: загрузка по копии в последнем блоке, блок 0 переписан"

# Порча слота на диске (QEMU остановлен): байт внутри контейнера слота A.
kill $qemu
wait $qemu 2>/dev/null || true
slot_blocks=$(((160 * 1024 * 1024 / 4096 - 1) / 2))
offset=$(((1 + 0 * slot_blocks + 1) * 4096 + 8192))
# Инверсия, а не 0xff: в случайных данных там мог быть и он.
byte=$(od -An -tu1 -j "$offset" -N 1 "$releases")
printf "\\x$(printf %02x $((byte ^ 255)))" | dd of="$releases" bs=1 seek=$offset conv=notrunc status=none
cp "$log" "$log.boot$n"
qemu=
boot
wait_log "release: WARNING: slot A: bad signature: slot dropped" 30 || fail "порча не замечена: $(grep -a 'release' "$log")"
runs factory || fail "после порчи не работает образ"
out=$(console release </dev/null)
grep -q "slot A: empty" <<<"$out" && grep -q "running: image bundle" <<<"$out" || fail "release после порчи: $out"
echo "ok   испорченный слот: подпись не сошлась при загрузке, слот отброшен, работает образ"

log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
cat "$log".boot* "$log" >"$work/all.log"
for e in "release stored $id sha256 [0-9a-f]* in slot A" "release confirmed $id sha256 [0-9a-f]* in slot A" "boot reboot from the console"; do
    grep -aq "audit: [0-9]* [0-9]* [0-9]* $e" "$work/all.log" || fail "нет записи журнала: $e"
done
grep -q "EXCEPTION\|panicked" "$work/all.log" && fail "ошибка в логе ядра"
echo "ok   releases: запись, подтверждение и перезагрузки — в защищённом журнале"
