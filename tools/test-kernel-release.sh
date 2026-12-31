#!/usr/bin/env bash
# Ядро из выпуска (kernel/src/chain.rs) в QEMU: ядро образа запускает ядро,
# которое принёс подписанный выпуск; загрузочный диск не меняется.
#   - без секрета release/kernel = allow выпуск с ядром не записывается;
#   - с ним: проба с ядром выпуска — оба процессора, том, программа и SSH с
#     ключами образа, загрузка посчитана один раз;
#   - после подтверждения выпуск без ядра принимается только с
#     --image-kernel, --live с другим ядром — отказ;
#   - ядро, которое падает при старте: две пробы и возврат к прежнему;
#   - ядро, которое не прочитало свой выпуск: программы образа с ним не
#     запускаются, две пробы и возврат;
#   - ядро, которое перестало доходить до тома, будучи действующим: после
#     трёх таких загрузок тот же выпуск работает с ядром образа;
#   - --image-kernel: снова ядро образа, данные тома на месте;
#   - с TPM (swtpm): PCR 11 — ядро выпуска, а с ядром образа — его метка. С UEFI
#     там же запечатан ключ хранилища (tools/test-sealing.sh): ключ хоста делает
#     машина, а после смены образа вводится запасной ключ;
#   - база ядра (KASLR) не повторяется ни у ядра образа, ни у ядра выпуска.
#   DATA_BUS  blk, scsi, nvme: через что ядро выпуска заново берёт диски
#   FIRMWARE  bios или uefi
#   KERNELS   каталог с k-*.kernel прошлого прогона: не собирать
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
source tools/qemu-server.sh
source tools/swtpm.sh
# SHA-256 базы в отладочном ядре — минута, а при запуске ядра выпуска база
# проверяется дважды.
export PROFILE=${PROFILE:-release} WSOS_TEST_ROUTES=1 WSOS_TRUST_GATEWAY=1

BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip kernel-release: нет $BUN"; exit 0; }
mkdir -p out
work=$(mktemp -d out/test-kernel-release.XXXXXX)
keys=$(mktemp -d)
secrets=$keys/secrets
cleanup() {
    if [[ -n ${qemu:-} ]]; then
        kill "$qemu" 2>/dev/null || true
        wait "$qemu" 2>/dev/null || true
    fi
    stop_tpm
    rm -rf "$keys"
}
trap cleanup EXIT
if command -v swtpm >/dev/null; then start_tpm "$work/tpm"; fi
# PCR 11 этой загрузки — как ожидалось (64 нуля — ядро не измерено)
measured() {
    [[ -n ${TPM:-} ]] || return 0
    out=$(console boot </dev/null | awk '$1 == "PCR" && $2 == 11 { print $3 }')
    [[ $out == "$1" ]] || fail "PCR 11: $out, а не $1"
}
mkdir -p "$secrets/audit" "$secrets/release"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
host_fp=$(ssh-keygen -lf "$keys/host_ed25519.pub" | cut -d' ' -f2)
python3 -c 'import secrets; print(secrets.token_hex(32))' >"$secrets/audit/key"
ssh-keygen -q -t ed25519 -N "" -C release -f "$keys/release"
cp "$keys/release.pub" "$secrets/release/ed25519.pub"
truncate -s 256M "$work/data.img"
truncate -s 512M "$work/releases.img"
if [[ ${DATA_BUS:-blk} == nvme ]]; then
    mkdir -p "$secrets/storage"
    printf '00:09.0\nWSOS-DATA\n1\nformat\n' >"$secrets/storage/nvme-data"
    printf '00:09.0\nWSOS-DATA\n2\nformat\n' >"$secrets/storage/nvme-releases"
fi
cat >"$work/app.toml" <<'EOF'
volume = true
audit = true

[program.app]
command = ["/bin/bun", "/app/volume.js"]
profile = "bun"
file_locks = true
port = 3000
EOF

# Ядра выпусков собираются без ключей SSH: те должны прийти от ядра образа.
# Загрузочные образы рядом не нужны, но build.sh собирает их вместе.
kernel() { # kernel ИМЯ [ФИЧИ]
    [[ -z ${KERNELS:-} ]] || { cp "$KERNELS/k-$1.kernel" "$work/"; return; }
    env -u ROOTFS -u BASE -u MANIFEST -u SECRETS WSOS_SSH_DIR="$keys/none" FEATURES="${2:-}" \
        OUT="$work/k-$1.img" tools/build.sh >"$work/build-$1.txt" 2>&1 || {
        tail -20 "$work/build-$1.txt" >&2
        exit 1
    }
    rm -f "$work/k-$1.img"
}
kernel new short-trial
kernel broken early-panic-test
kernel lost chain-lost-test
BUN=$BUN ROOTFS="$keys/rootfs" tools/bun-rootfs.sh >/dev/null
{ read -r base; read -r layer; } < <(tools/rootfs-layers.sh "$keys/rootfs")

export WSOS_SSH_DIR=$keys SMP=${SMP:-2} MEMORY=2G CPU=max APP_PORT=3000 TIMEOUT=900 \
    ROOTFS=$layer BASE=$base SECRETS=$secrets MANIFEST=$work/app.toml \
    DATA_DISK=$work/data.img RELEASE_DISK=$work/releases.img
release() { # release ИМЯ [КЛЮЧИ wsos bundle]
    local name=$1
    shift
    wsos_bundle "$work/$name.img" --rootfs "$layer" --manifest "$work/app.toml" --base "$base" "$@" >/dev/null
    rm -f "$work/$name.img.sig"
    ssh-keygen -q -Y sign -f "$keys/release" -n wsos-release "$work/$name.img" </dev/null
}
release new --kernel "$work/k-new.kernel"
release broken --kernel "$work/k-broken.kernel"
release lost --kernel "$work/k-lost.kernel"
release plain
new_sha=$(sha256sum "$work/k-new.kernel" | cut -c1-16)
wsos_bundle "$work/x.img" --kernel "$BUN" >"$work/x.txt" 2>&1 && fail "wsos bundle взял ядром чужой ELF"

ssh_opts=(-F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile="$keys/known"
    -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client")
console() { timeout 180 ssh "${ssh_opts[@]}" wsos@127.0.0.1 "$@"; }
stop() {
    kill "$qemu" 2>/dev/null || true
    wait "$qemu" 2>/dev/null || true
    cp "$log" "$log.boot$n"
    qemu=
}
set_release() { # set_release ИМЯ [КЛЮЧИ release set]
    local name=$1
    shift
    cat "$work/$name.img.sig" "$work/$name.img" | console release set "$@"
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
shown() { grep -a "chain:\|release:\|panic\|EXCEPTION\|volume:" "$log" | tail -25; }
app=http://127.0.0.1:$((HOST_PORT + 2))
serves() { retry 90 curl -sf --max-time 5 "$app$1" -o "$work/answer"; }
n=0
prebuilt=
boot() { # новая загрузка; прежний лог — в $log.bootN
    if [[ -n ${qemu:-} ]]; then
        kill "$qemu" 2>/dev/null || true
        wait "$qemu" 2>/dev/null || true
        cp "$log" "$log.boot$n"
    fi
    n=$((n + 1))
    start_server "kernel-release-${work##*.}" "$prebuilt"
    trap cleanup EXIT
}
gone() { ! kill -0 "$qemu" 2>/dev/null; }
reboot() {
    out=$(console reboot </dev/null) || fail "reboot: $out"
    retry 60 gone || fail "после reboot QEMU не остановился"
    # Пока машина была заперта, ключ хоста был временный.
    rm -f "$keys/known"
    boot
}

boot
serves /init || fail "программа образа не отвечает: $(shown)"
spare=
if grep -q "sealed in the TPM" <<<"$(console vault </dev/null)"; then
    spare=$(console vault spare </dev/null | head -1)
    host_fp=$(ssh-keygen -lf "$keys/known" | cut -d' ' -f2)
fi
out=$(set_release new) && fail "без release/kernel выпуск с ядром принят: $out"
grep -q "this image does not accept kernels from releases" <<<"$out" || fail "отказ: $out"
echo "ok   без секрета release/kernel выпуск с ядром не записан"

# Владелец разрешил ядра из выпусков: другой образ, тот же том.
printf 'allow\n' >"$secrets/release/kernel"
# С TPM ключ хранилища в другом образе закрыт до запасного — это и есть ошибка в логе.
WSOS_EXPECT_ERROR="vault: ERROR: the vault key does not open" boot
serves "/insert?k=100" || fail "программа образа: $(shown)"
if [[ -n $spare ]]; then
    out=$(console vault recover <<<"$spare") || fail "vault recover: $out"
fi
out=$(console release </dev/null)
grep -q "^kernel: image (a release may bring its own)" <<<"$out" || fail "release: $out"
out=$(set_release new) || fail "release set: $out"
grep -q "^kernel: $new_sha from the release" <<<"$out" || fail "release set не назвал ядро: $out"
reboot
wait_log "chain: starting kernel ${new_sha:0:12} of the release" 60 || fail "ядро выпуска не запущено: $(shown)"
serves /check || fail "с ядром выпуска программа не отвечает: $(shown)"
grep -q ok "$work/answer" || fail "integrity_check: $(cat "$work/answer")"
wait_log "boot: kernel_main" 90 2 && [[ $(grep -ac "boot: kernel_main" "$log") == 2 ]] || fail "запусков ядра не два: $(grep -a 'kernel_main' "$log")"
measured "$(tools/pcr.py --kernel "$work/k-new.kernel")"
out=$(console release </dev/null) || fail "SSH с ядром выпуска: $out"
grep -q "^running: slot A (trial boot 1 of 2" <<<"$out" || fail "проба посчитана не один раз: $out"
grep -q "^kernel: $new_sha from the release in slot A" <<<"$out" || fail "release: $out"
[[ $(metric cpus) == "$SMP" ]] || fail "процессоров $(metric cpus), а не $SMP"
[[ $(metric boot_early_failures) == 0 ]] || fail "запуск ядра выпуска посчитан сбоем: $(metric boot_early_failures)"
grep -q "$host_fp" <<<"$(ssh-keygen -lf "$keys/known")" || fail "ключ хоста не тот, что с ядром образа"
echo "ok   ядро выпуска: $SMP процессора, том, программа и SSH с ключами образа; загрузка посчитана один раз"

out=$(console release confirm </dev/null) || fail "release confirm: $out"
out=$(set_release plain) && fail "выпуск без ядра принят молча: $out"
grep -q "release set --image-kernel" <<<"$out" || fail "отказ без подсказки: $out"
out=$(set_release broken --live) && fail "--live с другим ядром принят: $out"
grep -q "the kernel differs from the running one" <<<"$out" || fail "--live: $out"
out=$(console release cancel </dev/null) || fail "release cancel: $out"
echo "ok   выпуск без ядра и --live с другим ядром — отказ с подсказкой"

# Три загрузки подряд, не дошедшие до тома: метка и счёт в области отчёта о
# сбое (kernel/src/crash.rs), как их оставило бы само ядро.
stop
python3 -I - "$work/data.img" <<'EOF'
import sys
with open(sys.argv[1], "r+b") as f:
    data = f.read()
    at = data.rindex(b"WSOSCRSH")
    f.seek(at + 33)
    f.write(b"\x01")
    f.seek(at + 48)
    f.write((2).to_bytes(4, "little"))
EOF
boot
serves /check || fail "с ядром образа вместо ядра выпуска программа не отвечает: $(shown)"
log_has "3 boots in a row failed early: the kernel of the release is not started this time" ||
    fail "ядро выпуска запущено и после трёх сбоев: $(shown)"
out=$(console release </dev/null)
grep -q "^running: slot A$" <<<"$out" && grep -q "^kernel: image" <<<"$out" || fail "release: $out"
reboot
serves /check || fail "программа не отвечает: $(shown)"
out=$(console release </dev/null)
grep -q "^kernel: $new_sha from the release in slot A" <<<"$out" || fail "после чистой загрузки не ядро выпуска: $out"
echo "ok   действующее ядро не дошло до тома трижды: тот же выпуск с ядром образа, затем снова со своим"

out=$(set_release broken) || fail "release set: $out"
out=$(console reboot </dev/null) || fail "reboot: $out"
retry 60 gone || fail "после reboot QEMU не остановился"
for boots in 1 2; do
    WSOS_EXPECT_PANIC=1 WSOS_READY_LOG="crash report saved on the data volume" boot
    log_has "early-panic-test: deliberate kernel panic" || fail "ядро не упало: $(shown)"
done
boot
wait_log "was not confirmed in 2 boots: back to" 60 || fail "нет отката: $(shown)"
serves /check || fail "после отката программа не отвечает: $(shown)"
out=$(console release </dev/null)
grep -q "^kernel: $new_sha from the release in slot A" <<<"$out" || fail "после отката не прежнее ядро: $out"
echo "ok   ядро, падающее при старте: две пробы, затем прежний выпуск со своим ядром"

out=$(set_release lost) || fail "release set: $out"
out=$(console reboot </dev/null) || fail "reboot: $out"
retry 60 gone || fail "после reboot QEMU не остановился"
for boots in 1 2; do
    WSOS_READY_LOG="the release cannot be read again: rebooting" boot
    retry 60 gone || fail "ядро без своего выпуска не перезагрузилось: $(shown)"
    log_lacks "apps: " || fail "с ядром выпуска запущены программы образа: $(shown)"
done
boot
wait_log "was not confirmed in 2 boots: back to" 60 || fail "нет отката: $(shown)"
serves /check || fail "после отката программа не отвечает: $(shown)"
out=$(console release </dev/null)
grep -q "^kernel: $new_sha from the release in slot A" <<<"$out" || fail "после отката не прежнее ядро: $out"
out=$(console release rollback </dev/null) && fail "откат к неподтверждённой пробе принят: $out"
grep -q "never confirmed" <<<"$out" || fail "release rollback: $out"
echo "ok   ядро без своего выпуска: программы образа не запущены, две пробы и прежний выпуск; откат к пробе — отказ"

out=$(set_release plain --image-kernel) || fail "release set --image-kernel: $out"
grep -q "^kernel: back to the one of the image" <<<"$out" || fail "release set --image-kernel: $out"
reboot
serves /check || fail "с ядром образа программа не отвечает: $(shown)"
grep -q ok "$work/answer" || fail "integrity_check: $(cat "$work/answer")"
out=$(console release </dev/null)
grep -q "^kernel: image" <<<"$out" || fail "release: $out"
measured "$(tools/pcr.py --image-kernel)"
log_lacks "chain: starting" || fail "запущено ядро выпуска"
grep -q "panicked\|EXCEPTION" <<<"$(grep -av "the previous boot ended with a kernel failure" "$log")" && fail "ошибка в логе ядра"
echo "ok   --image-kernel: снова ядро образа, база на томе цела"

# KASLR: адрес свой у каждого запуска ядра — и у ядра образа, и у ядра выпуска.
stop
bases=$(grep -a -h -o "mem: kernel base 0x[0-9a-f]*" "$log".boot*)
started=$(wc -l <<<"$bases")
[[ $started -gt 6 && $(sort -u <<<"$bases" | wc -l) == "$started" ]] || fail "базы ядра повторяются: $bases"
echo "ok   kaslr: $started запусков, все по разным адресам"
