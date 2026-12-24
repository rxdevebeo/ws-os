#!/usr/bin/env bash
# Аварийные загрузки и откат (kernel/src/boot.rs, FAILURES О4, О5) в QEMU.
# Сбои вносятся снаружи, через QMP (tools/qmp.py), в немодифицированное ядро:
#   - system_reset и quit после подтверждения (boot confirm) — аварийные
#     загрузки: счёт за час растёт, хотя каждая подтверждена;
#   - reboot с консоли — штатная: не считается;
#   - кнопка питания ACPI (system_powerdown, так выключает провайдер) —
#     штатная остановка и выключение S5: тоже не считается;
#   - третья аварийная за час — режим восстановления; выпуска нет —
#     программы запускаются сами через минуту;
#   - на выпуске (оба слота заняты, действует B): три аварийные — откат на
#     выпуск из слота A без человека, затем его проба и подтверждение.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
source tools/qemu-server.sh

cargo build -q -p wsos-userland --target x86_64-unknown-none --release --target-dir "$WSOS_TARGET_DIR"
hello=$WSOS_TARGET_DIR/x86_64-unknown-none/release/hello

work=out/test-crashes
secrets=$work/secrets
keys=$work/ssh
data=$work/data.img
releases=$work/releases.img
rm -rf "$work" out/test-crashes.log.boot*
mkdir -p "$secrets/audit" "$secrets/release" "$keys" "$work/rootfs/bin"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
python3 -c 'import secrets; print(secrets.token_hex(32))' >"$secrets/audit/key"
ssh-keygen -q -t ed25519 -N "" -C release -f "$work/release"
cp "$work/release.pub" "$secrets/release/ed25519.pub"
truncate -s 160M "$data"
truncate -s 160M "$releases"
cp "$hello" "$work/rootfs/bin/hello"
for v in factory v2 v3; do
    mkdir -p "$work/$v/bin"
    cp "$hello" "$work/$v/bin/hello"
    cat >"$work/$v.toml" <<EOF
volume = true
audit = true

[program.$v]
command = ["/bin/hello"]
profile = "unrestricted"
restart = false
EOF
done
for v in v2 v3; do
    wsos_bundle "$work/$v.img" --rootfs "$work/$v" --manifest "$work/$v.toml" >/dev/null
    ssh-keygen -q -Y sign -f "$work/release" -n wsos-release "$work/$v.img" </dev/null
done

export ROOTFS=$work/rootfs SECRETS=$secrets MANIFEST=$work/factory.toml MEMORY=1G TIMEOUT=300 DATA_DISK=$data RELEASE_DISK=$releases
trap 'rm -rf "$secrets" "$keys"; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
console() {
    timeout 120 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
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
stopped() { ! kill -0 "$qemu" 2>/dev/null; }
n=0
boot() { # новая загрузка; прежний лог — в $log.bootN
    if [[ -n ${qemu:-} ]]; then
        retry 30 stopped || fail "QEMU не остановился"
        wait $qemu 2>/dev/null || true
        cp "$log" "$log.boot$n"
    fi
    n=$((n + 1))
    start_server crashes
}
crash() { # crash КОМАНДА-QMP: сбой снаружи, затем новая загрузка
    qmp "$1" || fail "qmp $1"
    boot
}
confirm() {
    out=$(console boot confirm) || fail "boot confirm: $out"
    grep -q "boot confirmed" <<<"$out" || fail "boot confirm: $out"
}
runs() { wait_log "user: $1\[[0-9]*\]: \(exited with code\|started at\)" 60; }
crashes_now() { metric boot_crashes_hour; }

# Образ, без выпуска.
boot
runs factory || fail "программа образа не запущена"
confirm
crash system_reset
wait_log "boot: 1 crashed boots of this image in the last hour" 30 || fail "сброс гипервизором не посчитан: $(grep -a 'boot:' "$log")"
[[ $(metric boot_attempts) == 1 ]] || fail "boot_attempts $(metric boot_attempts) после подтверждённой загрузки"
confirm
crash quit
[[ $(crashes_now) == 2 ]] || fail "после quit boot_crashes_hour $(crashes_now)"
echo "ok   system_reset и quit (QMP) после подтверждения — аварийные: за час 1, 2; попытки — с 1"

out=$(console reboot) || fail "reboot: $out"
boot
[[ $(crashes_now) == 2 ]] || fail "штатный reboot посчитан: boot_crashes_hour $(crashes_now)"
log_lacks "boot: attempt" || fail "штатный reboot — новая попытка: $(grep -a 'boot:' "$log")"
confirm
echo "ok   reboot с консоли не считается: за час по-прежнему 2"

# «Shutdown» у провайдера — кнопка питания ACPI: штатная остановка и S5.
qmp system_powerdown || fail "qmp system_powerdown"
wait_log "acpi: power button pressed" 10 || fail "кнопка питания не замечена: $(grep -a 'acpi:' "$log")"
wait_log "boot: clean stop done: powering off" 60 || fail "нет штатной остановки: $(grep -a 'boot:\|acpi:' "$log" | tail -3)"
retry 30 stopped || fail "QEMU не выключился после S5: $(grep -a 'boot:\|acpi:' "$log" | tail -2)"
boot
[[ $(crashes_now) == 2 ]] || fail "выключение кнопкой посчитано аварийным: boot_crashes_hour $(crashes_now)"
log_lacks "boot: attempt" || fail "выключение кнопкой — новая попытка: $(grep -a 'boot:' "$log")"
confirm
echo "ok   кнопка питания (system_powerdown): программы остановлены, том зафиксирован, S5; не аварийная"

crash system_reset
wait_log "boot: WARNING: recovery mode: 3 crashed boots in the last hour" 30 || fail "нет режима восстановления: $(grep -a 'boot:' "$log")"
wait_log "boot: programs start by themselves in 1 min" 5 || fail "нет паузы 1 мин: $(grep -a 'boot:' "$log")"
[[ $(metric boot_recovery) == 1 ]] || fail "boot_recovery $(metric boot_recovery)"
out=$(console boot confirm) && fail "boot confirm в режиме восстановления: $out"
sleep 5
log_lacks "user: factory\[" || fail "в режиме восстановления программа запущена"
wait_log "boot: recovery pause over: starting programs" 90 || fail "программы не запустились сами: $(grep -a 'boot:' "$log" | tail -3)"
runs factory || fail "после паузы программа не запущена"
[[ $(metric boot_recovery) == 0 ]] || fail "после паузы boot_recovery $(metric boot_recovery)"
echo "ok   третья аварийная за час — режим восстановления, выпуска нет: программы сами через 1 мин"

out=$(console boot clear) || fail "boot clear: $out"
[[ $(crashes_now) == 0 ]] || fail "boot clear: boot_crashes_hour $(crashes_now)"

# Выпуски: v2 в слоте A, затем v3 в слоте B, оба подтверждены.
set_release() { # set_release ВЕРСИЯ СЛОТ
    out=$(cat "$work/$1.img.sig" "$work/$1.img" | timeout 120 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 release set) ||
        fail "release set $1: $out"
    grep -q "stored in slot $2, signature ok" <<<"$out" || fail "release set $1: $out"
    out=$(console reboot) || fail "reboot: $out"
    boot
    runs "$1" || fail "выпуск $1 не запущен: $(grep -a 'release' "$log")"
    out=$(console release confirm) || fail "release confirm $1: $out"
}
set_release v2 A
set_release v3 B
confirm
crash system_reset
confirm
crash quit
confirm
crash system_reset
wait_log "boot: WARNING: recovery mode: 3 crashed boots in the last hour" 30 || fail "v3: нет режима восстановления: $(grep -a 'boot:' "$log")"
wait_log "boot: rolling back: previous release .* in slot A is tried" 10 || fail "v3: нет отката: $(grep -a 'boot:\|release' "$log")"
log_lacks "user: v3\[" || fail "в режиме восстановления запущен v3"
# Ядро само перезагружает машину (с -no-reboot QEMU завершается).
boot
wait_log "release: slot A: release .*, trial boot 1 of 2" 30 || fail "после отката нет пробы слота A: $(grep -a 'release' "$log")"
runs v2 || fail "после отката v2 не запущен"
[[ $(metric boot_recovery) == 0 ]] || fail "после отката boot_recovery $(metric boot_recovery)"
[[ $(crashes_now) == 0 ]] || fail "после отката (другой образ) boot_crashes_hour $(crashes_now)"
out=$(console release confirm) || fail "release confirm после отката: $out"
echo "ok   v3 (слот B): три аварийные — откат на v2 (слот A) без человека, проба v2 запущена и подтверждена"

grep -aq "audit: [0-9]* [0-9]* [0-9]* boot recovery mode: 3 crashed boots in the last hour" "$log.boot$((n - 1))" || fail "нет записи режима восстановления в журнале"
grep -aq "audit: [0-9]* [0-9]* [0-9]* release rollback: " "$log.boot$((n - 1))" || fail "нет записи отката в журнале"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
grep -q "EXCEPTION\|panicked" "$log" "$log".boot* && fail "ошибка в логе ядра"
echo "ok   crashes: режим восстановления и откат — в защищённом журнале"
