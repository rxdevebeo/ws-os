#!/usr/bin/env bash
# Изменения с консоли, которых том не принял (kernel/src/state.rs,
# save_unsaved), в QEMU; диск тома — сервер NBD с ошибками записи:
#   - карантин, правило, ключ входа, state apply и отзыв ключа выпуска при
#     ошибке записи действуют, ответ и status (not-saved) говорят, что они до
#     перезагрузки;
#   - диск исправен: повтор той же команды дописывает их на том, хотя менять
#     ей нечего, и not-saved уходит;
#   - перезагрузка с чистым диском выпусков: карантин, правила и отзывы на
#     месте — они были на томе;
#   - без тома: карантин виден в status, отзыв предупреждает об одной копии.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
source tools/qemu-server.sh

hello=$WSOS_TARGET_DIR/x86_64-unknown-none/release/hello
cargo build -q -p wsos-userland --target x86_64-unknown-none --release --target-dir "$WSOS_TARGET_DIR"

mkdir -p out
work=$(mktemp -d out/test-settings-saved.XXXXXX)
keys=$(mktemp -d)
secrets=$keys/secrets
qemu=
nbd=
off() {
    [[ -n $qemu ]] || return 0
    kill "$qemu" 2>/dev/null || true
    wait "$qemu" 2>/dev/null || true
    qemu=
}
cleanup() {
    off
    [[ -z $nbd ]] || kill "$nbd" 2>/dev/null || true
    rm -rf "$keys"
}
trap cleanup EXIT
mkdir -p "$secrets/audit" "$secrets/release" "$secrets/ssh" "$work/rootfs/bin"
for k in host_ed25519 client gone release spare code; do ssh-keygen -q -t ed25519 -N "" -C "wsos-test-$k" -f "$keys/$k"; done
cat "$keys/client.pub" "$keys/gone.pub" >"$keys/authorized_keys"
python3 -I tools/ssh-keys.py host-seed "$keys/host_ed25519" >"$secrets/ssh/host_ed25519"
export WSOS_SSH_DIR=$keys
python3 -c 'import secrets; print(secrets.token_hex(32))' >"$secrets/audit/key"
cp "$keys/release.pub" "$secrets/release/ed25519.pub"
cp "$keys/spare.pub" "$secrets/release/spare.pub"
cp "$keys/code.pub" "$secrets/release/code.pub"
fp() { ssh-keygen -lf "$keys/$1.pub" | cut -d' ' -f2; }
truncate -s 160M "$work/data.img" "$work/releases.img" "$work/blank.img"
cp "$hello" "$work/rootfs/bin/hello"
cat >"$work/m.toml" <<'EOF'
volume = true
audit = true

[program.app]
command = ["/bin/hello"]
profile = "unrestricted"
restart = false
EOF

nbd_port=$((HOST_PORT + 20))
faults=$work/nbd.faults
python3 -I tools/nbd-faults.py "$nbd_port" "$work/data.img" "$faults" >"$work/nbd.log" 2>&1 &
nbd=$!
img=$work/wsos.img
export ROOTFS=$work/rootfs SECRETS=$secrets MANIFEST=$work/m.toml MEMORY=1G TIMEOUT=300
export RELEASE_DISK=$work/releases.img DATA_DISK=nbd://127.0.0.1:$nbd_port
OUT=$img tools/build.sh >"$work/build.txt" 2>&1 || { tail -20 "$work/build.txt" >&2; exit 1; }

console() {
    timeout 120 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@"
}
n=0
boot() {
    off
    [[ $n == 0 ]] || cp "$log" "$work/boot$n.log"
    n=$((n + 1))
    start_server settings-saved "$img"
    trap cleanup EXIT
    for ((i = 0; i < 60; i++)); do console version </dev/null >/dev/null 2>&1 && return 0; sleep 1; done
    fail "SSH не отвечает: $(tail -4 "$log")"
}
break_disk() { echo write >"$faults"; }
fix_disk() { rm -f "$faults"; }
# Что status называет несохранённым.
unsaved() {
    console status --json </dev/null | python3 -I -c '
import json, sys
print(" ".join(p["text"] for p in json.load(sys.stdin)["problems"] if p["code"] == "not-saved"))'
}
run() { out=$(console "$@" </dev/null) || fail "$*: $out"; } # run КОМАНДА…: ответ в $out
# Изменение действует, но том его не принял: код выхода 1 и причина not-saved.
lost() {
    local code=0
    out=$(console "$@" </dev/null) || code=$?
    [[ $code == 1 ]] || fail "$*: код $code вместо 1: $out"
    says "not-saved"
}
refused() { out=$(console "$@" </dev/null) && fail "$* принята: $out"; true; }
says() { grep -qi -- "$1" <<<"$out" || fail "нет «$1»: $out"; }

boot
[[ -z $(unsaved) ]] || fail "not-saved до ошибок: $(unsaved)"

# Карантин.
break_disk
lost quarantine app
says "NOT saved on the volume"
[[ $(unsaved) == *quarantine* ]] || fail "status молчит о карантине: $(unsaved)"
lost quarantine app
says "already in quarantine; .*NOT saved"
fix_disk
run quarantine app
says "already in quarantine; saved on the data volume"
[[ -z $(unsaved) ]] || fail "not-saved после записи: $(unsaved)"
refused quarantine app
says "already in quarantine"
echo "ok   карантин: ошибка записи видна в ответе и status, повтор дописывает"

# Правило, порог и ключ входа: повтору менять нечего.
break_disk
lost allow http add 10.0.2.0/24
says "not saved on the volume"
lost key del "$(fp gone)"
says "not saved on the volume"
[[ $(unsaved) == *rules*keys* ]] || fail "status: $(unsaved)"
fix_disk
run allow http add 10.0.2.0/24
says "nothing to change"
says "earlier changes saved on the data volume: rules, keys"
[[ -z $(unsaved) ]] || fail "not-saved после записи: $(unsaved)"
echo "ok   повтор allow дописывает и правило, и отзыв ключа входа"

# Файл состояния.
console state export </dev/null | sed 's/^end$/noexec app\nend/' >"$work/want.state"
break_disk
out=$(console state apply <"$work/want.state") && fail "state apply без тома — успех: $out"
says "not saved on the volume"
fix_disk
out=$(console state apply <"$work/want.state") || fail "повтор state apply: $out"
says "nothing to change"
says "earlier changes saved on the data volume: .*rules"
out=$(console state apply <"$work/want.state") || fail "state apply: $out"
grep -q "earlier changes" <<<"$out" && fail "третий раз писать нечего: $out"
echo "ok   повтор state apply дописывает файл состояния"

# Отзыв ключа выпуска: заголовок записан, том — нет.
break_disk
lost release key revoke "$(fp release)"
says "only the release disk holds it"
[[ $(unsaved) == *"revoked release keys"* ]] || fail "status молчит об отзыве: $(unsaved)"
refused release key revoke
says "only the release disk holds it: release key revoke $(fp release)"
refused release key revoke "$(fp release)"
says "the volume is not written"
fix_disk
run release key revoke "$(fp release)"
says "now saved on the data volume too"
[[ -z $(unsaved) ]] || fail "not-saved после записи: $(unsaved)"
refused release key revoke "$(fp release)"
says "already revoked"
echo "ok   повтор отзыва пишет его копию на том"

export RELEASE_DISK=$work/blank.img
boot
log_has "app is in quarantine: not started" || fail "карантин не пережил перезагрузку"
run release key
says "working: $(fp release) (revoked)"
run rules
says "^allow http     10.0.2.0/24$"
says "^noexec         app$"
timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
    -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none -i "$keys/gone" wsos@127.0.0.1 version </dev/null >/dev/null 2>&1 &&
    fail "отозванный ключ входа действует"
echo "ok   после перезагрузки с чистым диском выпусков всё на месте"

# Заголовок на чистом диске выпусков: иначе без тома ядро взяло бы под том
# этот пустой диск. Рабочий ключ отозван только на томе.
run release key revoke "$(fp code)"
unset DATA_DISK
WSOS_EXPECT_ERROR='volume' boot
run quarantine app
says "in effect until reboot: no data volume"
[[ $(unsaved) == *"no data volume"* ]] || fail "status без тома: $(unsaved)"
run release key revoke "$(fp release)"
says "no data volume: only the release disk holds the revocation"
echo "ok   без тома: status помнит о карантине, отзыв предупреждает об одной копии"

log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
grep -l "EXCEPTION\|panicked" "$work"/boot*.log "$log" && fail "ошибка в логе ядра"
rm -rf "$work"
echo "ok   settings-saved"
