#!/usr/bin/env bash
# Сбой ядра до подключения тома (kernel/src/crash.rs, ранний этап) в QEMU:
#   - первая загрузка с томом пишет заголовок области отчёта в конец диска;
#   - сборка early-panic-test паникует после метки раннего этапа: отчёт
#     записан, пауза 30 с; вторая такая подряд — «1 подряд», пауза 60 с;
#   - обычная загрузка видит 2 ранних сбоя подряд (boot_early_failures) и
#     отчёт с причиной; после подключения тома метка снята — следующая
#     загрузка чистая;
#   - boot clear ключа с правом restart отчёт не гасит, администратора — гасит.
# Паузы не выжидаются: QEMU останавливается, как только отчёт записан.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
source tools/qemu-server.sh

cargo build -q -p wsos-userland --target x86_64-unknown-none --release --target-dir "$WSOS_TARGET_DIR"
work=out/test-early-crash
rm -rf "$work"
mkdir -p "$work/app/bin"
cp "$WSOS_TARGET_DIR/x86_64-unknown-none/release/hello" "$work/app/bin/hello"
truncate -s 160M "$work/data.img"
printf 'volume = true\n\n[program.hello]\ncommand = ["/bin/hello"]\nprofile = "unrestricted"\nrestart = false\n' >"$work/manifest.toml"
keys=$work/ssh
mkdir -p "$keys"
for k in host_ed25519 client restarter; do ssh-keygen -q -t ed25519 -N "" -f "$keys/$k"; done
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
as() { # as КЛЮЧ команда…
    local key=$1
    shift
    timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none -i "$keys/$key" wsos@127.0.0.1 "$@" </dev/null
}
export ROOTFS=$work/app MANIFEST=$work/manifest.toml MEMORY=1G TIMEOUT=300 DATA_DISK=$work/data.img
trap 'kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT

wait_log() {
    for ((i = 0; i < $2; i++)); do
        grep -aq "$1" "$log" && return 0
        kill -0 $qemu 2>/dev/null || break
        sleep 1
    done
    grep -aq "$1" "$log"
}
stop() {
    kill $qemu 2>/dev/null || true
    wait $qemu 2>/dev/null || true
}
normal() { # N: обычная загрузка до подключения тома
    start_server early-crash
    wait_log "volume: " 60 || fail "том не подключён: $(grep -a 'volume\|blk' "$log" | tail -3)"
    cp "$log" "$work/boot$1.log"
}
img=out/test-early-panic.img
WSOS_TEST_ROUTES=1 WSOS_TRUST_GATEWAY=1 FEATURES=early-panic-test OUT=$img tools/build.sh >/dev/null || fail "сборка early-panic-test"
early_panic() { # N ПАУЗА: загрузка с паникой на раннем этапе
    log=$work/boot$1.log
    QMP_PORT=$((HOST_PORT + 4)) IMG=$img tools/qemu.sh </dev/null >"$log" 2>&1 &
    qemu=$!
    wait_log "crash report saved on the data volume" 120 || fail "загрузка $1: отчёт не записан: $(tail -3 "$log")"
    log_has "early-panic-test: deliberate kernel panic" || fail "загрузка $1: нет паники"
    log_has "before the data volume was mounted .*rebooting in $2 s" || fail "загрузка $1: пауза не $2 с: $(grep -a 'rebooting' "$log")"
    stop
}

normal 1
[[ $(metric boot_early_failures) == 0 ]] || fail "boot_early_failures=$(metric boot_early_failures) на чистом томе"
stop
echo "ok   первая загрузка: том размечен, заголовок области отчёта записан"

early_panic 2 30
early_panic 3 60
grep -aq "WARNING: 1 boot(s) in a row failed before the data volume was mounted" "$work/boot3.log" ||
    fail "вторая ранняя паника не видит первую: $(grep -a 'boot:' "$work/boot3.log" | tail -3)"
echo "ok   ранние паники: отчёт записан, пауза 30 с, затем 60 с"

normal 4
log_has "WARNING: 2 boot(s) in a row failed before the data volume was mounted" || fail "ранние сбои не посчитаны: $(grep -a 'boot:' "$log" | tail -3)"
log_has "the previous boot ended with a kernel failure .*early-panic-test" || fail "нет причины в отчёте: $(grep -a 'boot:' "$log" | tail -3)"
[[ $(metric boot_early_failures) == 2 ]] || fail "boot_early_failures=$(metric boot_early_failures)"
[[ $(metric boot_kernel_failed) == 1 ]] || fail "boot_kernel_failed=$(metric boot_kernel_failed)"
echo "ok   обычная загрузка после них: 2 ранних сбоя подряд, причина из отчёта"

out=$(as client "key add can=restart expires=30d $(cat "$keys/restarter.pub")") || fail "key add: $out"
out=$(as restarter boot clear) || fail "boot clear ключа restart: $out"
[[ $out == *"only an admin key hides it"* ]] || fail "boot clear ключа restart молчит об отчёте: $out"
[[ $(metric boot_kernel_failed) == 1 ]] || fail "ключ restart погасил отчёт о сбое"
grep -q "early-panic-test" <<<"$(as client boot crash)" || fail "отчёт о сбое пропал"
out=$(as client boot clear) || fail "boot clear: $out"
[[ $out != *"only an admin key"* && $(metric boot_kernel_failed) == 0 ]] || fail "администратор не погасил отчёт: $out"
stop
echo "ok   отчёт о сбое гасит только администратор"

normal 5
log_lacks "in a row failed before the data volume" || fail "метка раннего этапа не снята"
[[ $(metric boot_early_failures) == 0 ]] || fail "boot_early_failures=$(metric boot_early_failures) после чистой загрузки"
stop
grep -aq "EXCEPTION" "$work"/boot*.log && fail "исключение в логе ядра"
echo "ok   early-crash: после подключения тома метка снята, следующая загрузка чистая"
