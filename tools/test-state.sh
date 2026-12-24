#!/usr/bin/env bash
# Желаемое состояние файлом (kernel/src/state.rs, wsos_manifest::state) и
# wsos fleet в QEMU (manifests/env.toml):
#   - ключ can=config: state export, diff и apply, но не env set, key add и
#     не rules confirm;
#   - state apply: правила, порог и окружение — одной записью в журнале;
#     после перезагрузки — с тома; повтор ничего не меняет;
#   - негодная строка или оборванный файл: отказ с номером строки, и ничего
#     не изменилось;
#   - чего в файле нет, то убрано; выгрузка — снова тот же файл;
#   - доступ к SSH из файла ждёт rules confirm, себе дверь не закрыть;
#   - ключ и секрет, которых нет в файле, видны в diff;
#   - wsos fleet: status, diff и apply по списку серверов.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip state: нет $BUN"; exit 0; }
source tools/env.sh
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
work=out/test-state
keys=$work/ssh
secrets=$work/secrets
rm -rf "$work" out/test-state.log.boot1
mkdir -p "$keys" "$secrets/audit"
for k in host_ed25519 client ci; do ssh-keygen -q -t ed25519 -N "" -C "wsos-test-$k" -f "$keys/$k"; done
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
audit_key=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
echo "$audit_key" >"$secrets/audit/key"
truncate -s 160M "$work/data.img"
slow=1
[[ ${WSOS_QEMU_ACCEL:-auto} != tcg && -w /dev/kvm ]] || slow=8

source tools/qemu-server.sh
export ROOTFS=$rootfs SECRETS=$secrets MANIFEST=manifests/env.toml MEMORY=2G CPU=max TIMEOUT=$((300 * slow)) APP_PORT=3000 DATA_DISK=$work/data.img
trap 'kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true; rm -rf "$keys" "$secrets"' EXIT
app=http://127.0.0.1:$((HOST_PORT + 2))
echo "[127.0.0.1]:$((HOST_PORT + 1)) $(cut -d' ' -f1,2 "$keys/host_ed25519.pub")" >"$work/known_hosts"
as() { # as КЛЮЧ команда… — данные из stdin
    local key=$1
    shift
    timeout $((60 * slow)) ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$work/known_hosts" \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none -i "$keys/$key" wsos@127.0.0.1 "$@"
}
value() { curl --silent --fail --max-time 10 "$app/env?name=$1"; }
wait_value() {
    for ((i = 0; i < 30 * slow; i++)); do
        [[ $(value "$1" 2>/dev/null) == "$2" ]] && return 0
        sleep 1
    done
    return 1
}
schema() { python3 -I tools/console-schema.py "$1" <<<"$out" || fail "$1: $out"; }

start_server state
wait_value LOG_LEVEL info || fail "программа не запустилась"
out=$(as client "key add can=config,status expires=1d $(cat "$keys/ci.pub")" </dev/null) || fail "key add: $out"
grep -q "note: config " <<<"$out" || fail "нет предупреждения о правах config: $out"
for c in "env set app A=1" "rules confirm" "allow http add 10.0.2.2" "keys" "secrets"; do
    out=$(as ci "$c" </dev/null) && fail "ключ config выполнил «$c»: $out"
done
as ci state export </dev/null >"$work/first" || fail "state export"
[[ $(head -n 1 "$work/first") == "wsos state 1" && $(tail -n 1 "$work/first") == end ]] || fail "state export: $(cat "$work/first")"
grep -c "^have key SHA256:" "$work/first" | grep -qx 2 || fail "ключи в выгрузке: $(cat "$work/first")"
grep -q "^allow\|^env\|^signal" "$work/first" && fail "изменений ещё нет: $(cat "$work/first")"
echo "ok   ключ can=config: выгрузка есть, отдельных команд правил, ключей и окружения нет"

{
    echo "wsos state 1"
    echo "env set app LOG_LEVEL=debug"
    echo "env set app NOTE=two  words"
    echo "signal breach hard_at 9"
    echo "allow http add 10.0.2.0/24"
    echo "noexec app"
    grep "^have" "$work/first"
    echo end
} >"$work/want"
out=$(as ci state diff --json <"$work/want") || fail "state diff: $out"
schema "state diff"
python3 -Ic 'import json,sys; d=json.load(sys.stdin); sys.exit(d["same"] or d["drift"] or len(d["add"]) != 5 or d["restart"] != ["app"])' <<<"$out" || fail "state diff: $out"
out=$(as client env </dev/null); grep -q "NOTE" <<<"$out" && fail "diff что-то изменил: $out"
for bad in "env set app PORT=1" "allow http add 0.0.0.0/0" "outbound app add 1.1.1.1:53"; do
    out=$(sed "s|^noexec app|&\n$bad|" "$work/want" | as ci state apply) && fail "негодный файл принят: $out"
    grep -q "^line 7: " <<<"$out" || fail "нет номера строки: $out"
done
out=$(head -n 4 "$work/want" | as ci state apply) && fail "оборванный файл принят: $out"
grep -q "cut off" <<<"$out" || fail "оборванный файл: $out"
out=$(as ci state apply </dev/null) && fail "пустой файл принят: $out"
as ci state export </dev/null | cmp - "$work/first" || fail "отказ что-то изменил"
echo "ok   diff ничего не меняет; негодная строка, оборванный и пустой файл — отказ целиком"

out=$(as ci state apply --json <"$work/want") || fail "state apply: $out"
schema ok
grep -q "saved on the data volume" <<<"$out" || fail "не сохранено: $out"
[[ $(value LOG_LEVEL) == info ]] || fail "окружение сменилось без перезапуска"
out=$(as client restart app </dev/null) || fail "restart: $out"
wait_value LOG_LEVEL debug || fail "после restart LOG_LEVEL: $(value LOG_LEVEL || true)"
[[ $(value NOTE) == "two  words" ]] || fail "NOTE: $(value NOTE)"
out=$(as client rules </dev/null)
grep -q "^allow http     10.0.2.0/24$" <<<"$out" && grep -q "^noexec         app$" <<<"$out" || fail "rules: $out"
out=$(as ci state apply <"$work/want") && grep -q "nothing to change" <<<"$out" || fail "повтор: $out"
as ci state export </dev/null >"$work/second"
[[ $(grep -v "^#" "$work/second" | sort) == "$(sort "$work/want")" ]] || fail "выгрузка не как файл: $(cat "$work/second")"
out=$(as client allow http add 10.0.2.0/24 </dev/null) && grep -q "nothing to change" <<<"$out" || fail "повтор allow add: $out"
echo "ok   apply: правила, порог и окружение; повтор ничего не меняет; выгрузка — тот же файл"

# Доступ к SSH: сеанс идёт с 10.0.2.2.
out=$(sed "s|^noexec app|&\nallow ssh add 192.0.2.1|" "$work/want" | as ci state apply) && fail "SSH закрыт самому сеансу: $out"
out=$(sed "s|^noexec app|&\nallow ssh add 10.0.2.0/24|" "$work/want" | as ci state apply) || fail "apply с SSH: $out"
grep -q "rules confirm within" <<<"$out" || fail "нет ожидания подтверждения: $out"
out=$(as ci state export </dev/null) && fail "выгрузка неподтверждённого: $out"
out=$(as client rules confirm </dev/null) || fail "rules confirm: $out"
echo "ok   доступ к SSH из файла ждёт rules confirm; закрыть дверь себе нельзя"

printf '127.0.0.1:%s want\n' "$((HOST_PORT + 1))" >"$work/hosts"
export WSOS_SSH_KEY=$keys/ci WSOS_KNOWN_HOSTS=$work/known_hosts
rc=0; out=$(tools/wsos fleet "$work/hosts" status) || rc=$?
[[ $rc == 1 ]] && grep -q "differs: 1 settings" <<<"$out" || fail "fleet status: $rc $out"
rc=0; out=$(tools/wsos fleet "$work/hosts" diff) || rc=$?
[[ $rc == 1 ]] && grep -q -- "- allow ssh add 10.0.2.0/24" <<<"$out" || fail "fleet diff: $rc $out"
sed -i "s|^noexec app|&\nallow ssh add 10.0.2.0/24|; s|LOG_LEVEL=debug|LOG_LEVEL=warn|" "$work/want"
sed -i '/^have secret/d' "$work/want"
out=$(tools/wsos fleet "$work/hosts" apply) || fail "fleet apply: $out"
rc=0; out=$(tools/wsos fleet "$work/hosts" status) || rc=$?
want_rc=0
grep -q "^have secret" "$work/first" && want_rc=1
[[ $rc == "$want_rc" ]] || fail "fleet status после apply: $rc $out"
echo "ok   wsos fleet: отличия видны, apply их убирает"

log_settled
kill $qemu
wait $qemu 2>/dev/null || true
cp "$log" "$log.boot1"
start_server state
wait_value LOG_LEVEL warn || fail "после перезагрузки LOG_LEVEL: $(value LOG_LEVEL || true)"
out=$(as ci state diff <"$work/want") && grep -q "nothing to change" <<<"$out" || fail "после перезагрузки: $out"
printf 'wsos state 1\nallow ssh add 10.0.2.0/24\nend\n' >"$work/empty"
out=$(as ci state apply <"$work/empty") || fail "сброс: $out"
out=$(as client env </dev/null); grep -q "console" <<<"$out" && fail "значения остались: $out"
echo "ok   после перезагрузки — с тома; чего нет в файле, то убрано"

for f in "$log.boot1" "$log"; do
    python3 -I tools/audit-verify.py "$audit_key" "$f" >/dev/null || fail "цепочка журнала $f"
done
[[ $(grep -ac "audit: [0-9]* [0-9]* [0-9]* state applied" "$log.boot1") == 3 ]] || fail "записей state в журнале: $(grep -a "state applied" "$log.boot1")"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
grep -aq "EXCEPTION\|panicked" "$log" "$log.boot1" && fail "ошибка в логе ядра"
echo "ok   state: по одной записи в журнале на файл, цепочка цела"
