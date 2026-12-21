#!/usr/bin/env bash
# Аппаратные ключи FIDO2 (manifest/src/hardware.rs) в QEMU с программным ключом
# (tools/fido-agent.py): настоящий ssh и ssh-keygen подписывают через агента.
#   - выпуск: release/ed25519.pub — ключ устройства; без касания, с
#     приписанным флагом, другим счётчиком и чужим приложением — отказ;
#   - вход: ключ добавлен командой key add, те же отказы; pin=required не
#     пускает по одному касанию;
#   - такой ключ подтверждает предложение агента; отпечаток — как у ssh-keygen.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -c 'import cryptography' 2>/dev/null || { echo "skip hardware-keys: нет python3-cryptography"; exit 0; }
source tools/env.sh
export HOST_PORT=${HOST_PORT:-19090}
source tools/qemu-server.sh

hello=$WSOS_TARGET_DIR/x86_64-unknown-none/release/hello
cargo build -q -p wsos-userland --target x86_64-unknown-none --release --target-dir "$WSOS_TARGET_DIR"

work=out/test-hardware-keys
keys=$work/ssh
secrets=$work/secrets
rm -rf "$work"
mkdir -p "$keys" "$secrets/audit" "$secrets/release" "$work/rootfs/bin"
# Сокет агента — в коротком пути: предел адреса Unix — 108 байт.
fido=$(mktemp -d)
python3 tools/fido-agent.py "$fido" &
agent=$!
cleanup() {
    kill "$agent" ${qemu:-} 2>/dev/null || true
    wait "$agent" ${qemu:-} 2>/dev/null || true
    rm -rf "$fido"
}
trap cleanup EXIT
for _ in {1..50}; do [[ -f $fido/key.pub ]] && break; sleep 0.1; done
[[ -f $fido/key.pub ]] || fail "программный ключ не запустился"

for name in host_ed25519 client helper; do ssh-keygen -q -t ed25519 -N "" -C "$name" -f "$keys/$name"; done
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
python3 -c 'import secrets; print(secrets.token_hex(32))' >"$secrets/audit/key"
cp "$fido/key.pub" "$secrets/release/ed25519.pub"
truncate -s 160M "$work/data.img"
truncate -s 64M "$work/releases.img"
cp "$hello" "$work/rootfs/bin/hello"
for name in factory v2; do
    cat >"$work/$name.toml" <<EOF
volume = true
audit = true

[program.$name]
command = ["/bin/hello"]
profile = "unrestricted"
restart = false
EOF
done
wsos_bundle "$work/v2.img" --rootfs "$work/rootfs" --manifest "$work/v2.toml" >/dev/null
export ROOTFS=$work/rootfs SECRETS=$secrets MANIFEST=$work/factory.toml MEMORY=1G TIMEOUT=400 \
    DATA_DISK=$work/data.img RELEASE_DISK=$work/releases.img

opts=(-F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
    -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes)
as() {
    local key=$1
    shift
    timeout 60 ssh "${opts[@]}" -o IdentityAgent=none -i "$keys/$key" wsos@127.0.0.1 "$@"
}
# hw РЕЖИМ КОМАНДА... — вход ключом устройства.
hw() {
    echo "$1" >"$fido/mode"
    shift
    timeout 60 ssh "${opts[@]}" -o IdentityAgent="$fido/agent.sock" -i "$fido/key.pub" wsos@127.0.0.1 "$@" </dev/null 2>&1
}
sign() {
    echo "$1" >"$fido/mode"
    rm -f "$work/v2.img.sig"
    SSH_AUTH_SOCK=$fido/agent.sock tools/wsos sign "$work/v2.img" --key "$fido/key.pub" --namespace wsos-release >/dev/null ||
        fail "wsos sign ($1)"
}

start_server hardware-keys
trap cleanup EXIT
for _ in {1..60}; do as client uptime </dev/null >/dev/null 2>&1 && break; sleep 1; done
fp=$(ssh-keygen -lf "$fido/key.pub" | cut -d' ' -f2)

# 1. Выпуск.
out=$(as client release key </dev/null) || fail "release key: $out"
grep -qF "working: $fp" <<<"$out" || fail "отпечаток ключа выпусков не $fp: $out"
for mode in untouched forged-touch forged-counter application; do
    sign "$mode"
    out=$(cat "$work/v2.img.sig" "$work/v2.img" | as client release set) && fail "выпуск, $mode: принят: $out"
    case $mode in
        untouched) grep -q "without touching" <<<"$out" ;;
        *) grep -q "bad signature" <<<"$out" ;;
    esac || fail "выпуск, $mode: $out"
    tools/wsos verify "$work/v2.img" --pub "$fido/key.pub" --namespace wsos-release >/dev/null 2>&1 &&
        fail "wsos verify, $mode: принята"
done
sign touch
tools/wsos verify "$work/v2.img" --pub "$fido/key.pub" --namespace wsos-release >/dev/null || fail "wsos verify: отказ"
ssh-keygen -q -Y check-novalidate -n wsos-release -s "$work/v2.img.sig" <"$work/v2.img" >/dev/null || fail "ssh-keygen не принял подпись"
out=$(cat "$work/v2.img.sig" "$work/v2.img" | as client release set) || fail "release set: $out"
grep -q "stored in slot A, signature ok" <<<"$out" || fail "release set: $out"
echo "ok   выпуск с подписью устройства принят; без касания, с подделанными флагами, счётчиком и приложением — отказ"

# 2. Вход.
out=$(hw touch uptime) && fail "ключ не добавлен, а вход прошёл: $out"
out=$(as client key add "$(cat "$fido/key.pub")" </dev/null) || fail "key add: $out"
grep -qF "$fp" <<<"$out" || fail "key add: отпечаток не $fp: $out"
out=$(hw touch uptime) || fail "вход с касанием: $out"
for mode in untouched forged-touch forged-counter application; do
    out=$(hw "$mode" uptime) && fail "вход, $mode: принят: $out"
done
out=$(as client keys </dev/null)
grep -F "$fp" <<<"$out" | grep -q "hardware key (touch)" || fail "keys: $out"
out=$(as client keys --json </dev/null) && python3 -I tools/console-schema.py keys <<<"$out" || fail "keys --json: $out"
grep -q '"hardware":"touch"' <<<"$out" || fail "keys --json: $out"
echo "ok   вход ключом устройства — только с касанием; keys называет его"

as client key add "pin=required $(cat "$fido/key.pub")" </dev/null >/dev/null || fail "key add pin=required"
out=$(hw touch uptime) && fail "pin=required, а вход без PIN прошёл: $out"
out=$(hw forged-pin uptime) && fail "приписанный флаг PIN принят: $out"
out=$(hw pin uptime) || fail "вход с PIN: $out"
grep -aq "signed without the PIN" "$log" || fail "в логе нет причины отказа"
echo "ok   pin=required: без PIN вход закрыт"

# 3. Подтверждение предложения ключом устройства.
as client key add "role=agent $(cat "$keys/helper.pub")" </dev/null >/dev/null || fail "key add agent"
out=$(as helper propose ban 192.0.2.9 600 hard test </dev/null 2>&1) || fail "propose: $out"
n=$(sed -n 's/^proposal \([0-9]*\): waiting.*/\1/p' <<<"$out")
code=$(sed -n 's/.*ssh HOST approve [0-9]* \([0-9a-f]*\)$/\1/p' <<<"$out")
[[ -n $n && -n $code ]] || fail "propose: $out"
out=$(hw touch approve "$n" "$code") && fail "подтверждение без PIN: $out"
out=$(hw pin approve "$n" "$code") || fail "approve: $out"
grep -a "audit: " "$log" | grep -aF "$fp" | grep -aq "proposal" || fail "в журнале нет подтверждения ключом устройства"
echo "ok   предложение подтверждено ключом устройства"
grep -aq "EXCEPTION\|panicked" "$log" && fail "ошибка в логе ядра"
echo "ok   hardware-keys"
