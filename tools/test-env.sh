#!/usr/bin/env bash
# Настройки программ без выпуска (kernel/src/envset.rs,
# wsos_manifest::envset) в QEMU (manifests/env.toml):
#   - env set: значение поверх манифеста и новая переменная — в окружении
#     программы после restart, до него — прежние;
#   - отказы: переменные ядра (PORT), переменная из секрета, чужой процесс;
#   - env — источник и значения; после перезагрузки — значения с тома;
#     env del — снова значение манифеста;
#   - workdir — рабочий каталог, HOME пишется и пуст после перезапуска;
#   - каждое изменение — запись env в защищённом журнале.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip env: нет $BUN"; exit 0; }
source tools/env.sh
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
keys=out/test-env-ssh
secrets=out/test-env-secrets
data=out/test-env-data.img
rm -rf "$keys" "$secrets" "$data" out/test-env.log.boot1
mkdir -p "$keys" "$secrets/audit"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
audit_key=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
echo "$audit_key" >"$secrets/audit/key"
truncate -s 160M "$data"
# Без KVM (TCG) машина в разы медленнее: сроки ожидания длиннее.
slow=1
[[ ${WSOS_QEMU_ACCEL:-auto} != tcg && -w /dev/kvm ]] || slow=8

source tools/qemu-server.sh
export ROOTFS=$rootfs SECRETS=$secrets MANIFEST=manifests/env.toml MEMORY=2G CPU=max TIMEOUT=$((300 * slow)) APP_PORT=3000 DATA_DISK=$data
trap 'rm -rf "$keys" "$secrets"; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
app=http://127.0.0.1:$((HOST_PORT + 2))
console() {
    timeout $((60 * slow)) ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
get() { curl --silent --fail --max-time 10 "$app/env?name=$1"; }
# wait_value ИМЯ ЗНАЧЕНИЕ — ждёт значения в окружении программы (перезапуск)
wait_value() {
    for ((i = 0; i < 30 * slow; i++)); do
        [[ $(get "$1" 2>/dev/null) == "$2" ]] && return 0
        sleep 1
    done
    return 1
}
boot() {
    start_server env
    wait_value LOG_LEVEL "$1" || fail "программа не запустилась или LOG_LEVEL не $1: $(get LOG_LEVEL || true)"
}

boot info
[[ $(get FEATURE_X) == unset ]] || fail "FEATURE_X до env set: $(get FEATURE_X)"
out=$(console env set app LOG_LEVEL=debug) || fail "env set: $out"
grep -q "saved on the data volume" <<<"$out" || fail "env set не сохранён на томе: $out"
out=$(console env set app "FEATURE_X=on and off") || fail "env set FEATURE_X: $out"
[[ $(get LOG_LEVEL) == info ]] || fail "окружение сменилось без перезапуска"
out=$(console restart app) || fail "restart: $out"
wait_value LOG_LEVEL debug || fail "после restart LOG_LEVEL не debug: $(get LOG_LEVEL || true)"
[[ $(get FEATURE_X) == "on and off" ]] || fail "FEATURE_X: $(get FEATURE_X)"
echo "ok   env set: значение поверх манифеста и новая переменная — после restart"

out=$(console env set app PORT=1) && fail "PORT задан с консоли: $out"
grep -q "set by the kernel" <<<"$out" || fail "PORT: $out"
out=$(console env set app DB_PASSWORD=x) && fail "переменная из секрета задана: $out"
grep -q "change it with secret set" <<<"$out" || fail "DB_PASSWORD: $out"
out=$(console env set nobody A=1) && fail "чужой процесс: $out"
grep -q "no such program or job" <<<"$out" || fail "nobody: $out"
out=$(console env) || fail "env: $out"
grep -q "^app            LOG_LEVEL            console\* debug$" <<<"$out" || fail "env: $out"
grep -q "^app            FEATURE_X            console  on and off$" <<<"$out" || fail "env: $out"
grep -q "^app            DB_PASSWORD          secret   (secret)$" <<<"$out" || fail "env: $out"
echo "ok   отказы (PORT, переменная секрета, чужой процесс); env — источник и значения"

log_settled
kill $qemu
wait $qemu 2>/dev/null || true
cp "$log" "$log.boot1"
boot debug
[[ $(get FEATURE_X) == "on and off" ]] || fail "после перезагрузки FEATURE_X: $(get FEATURE_X)"
echo "ok   после перезагрузки — значения с тома"

out=$(console env del app LOG_LEVEL) || fail "env del: $out"
out=$(console env del app LOG_LEVEL) && fail "повторный env del принят: $out"
out=$(console restart app) || fail "restart: $out"
wait_value LOG_LEVEL info || fail "после env del LOG_LEVEL не из манифеста: $(get LOG_LEVEL || true)"
echo "ok   env del: снова значение манифеста"

dirs() { curl --silent --fail --max-time 10 "$app/dirs"; }
fresh() { # после (пере)запуска: первый ответ — каталог пуст
    local got= i
    for ((i = 0; i < 30 * slow; i++)); do
        got=$(dirs 2>/dev/null) || got=
        [[ -z $got ]] || break
        sleep 1
    done
    [[ $got == "/app true /run/home/.cache/app false" ]] || fail "каталоги после $1: «$got»"
}
fresh "запуска"
again=$(dirs) || true
[[ $again == "/app true /run/home/.cache/app true" ]] || fail "файл в HOME не остался: «$again»"
console restart app >/dev/null || fail "restart"
for ((i = 0; i < 30 * slow; i++)); do log_has "app\[[0-9]*\]: exited with code 143" && break; sleep 1; done
fresh "перезапуска"
echo "ok   workdir — рабочий каталог; HOME пишется, после перезапуска пуст"

tz=$(curl --silent --fail --max-time 10 "$app/tz") || fail "/tz"
[[ $tz == "Europe/Moscow -180 15" ]] || fail "пояс из timezone: $tz (ждали Europe/Moscow -180 15)"
[[ $(get TZ) == Europe/Moscow ]] || fail "TZ: $(get TZ)"
out=$(console env set app TZ=Mars/Olympus) || fail "env set TZ: $out"
console restart app >/dev/null 2>&1 || true
for ((i = 0; i < 30 * slow; i++)); do
    grep -aq "TZ: no such zone" "$log" && break
    sleep 1
done
log_has "TZ: no such zone in /usr/share/zoneinfo" || fail "программа с поясом не из rootfs: нет отказа в логе"
curl --silent --fail --max-time 5 "$app/tz" >/dev/null 2>&1 && fail "программа с неизвестным поясом отвечает"
out=$(console env del app TZ) || fail "env del TZ: $out"
console restart app >/dev/null 2>&1 || true
for ((i = 0; i < 60 * slow; i++)); do
    [[ $(curl --silent --max-time 5 "$app/tz" 2>/dev/null) == "Europe/Moscow -180 15" ]] && break
    sleep 1
done
[[ $(curl --silent --max-time 5 "$app/tz") == "Europe/Moscow -180 15" ]] || fail "после env del TZ программа не вернулась"
echo "ok   timezone: Europe/Moscow в Bun (ICU), пояса нет в rootfs — не запущена, env del — снова работает"

for f in "$log.boot1" "$log"; do
    python3 -I tools/audit-verify.py "$audit_key" "$f" >/dev/null || fail "цепочка журнала $f"
done
grep -aq "audit: [0-9]* [0-9]* [0-9]* env set app LOG_LEVEL=debug" "$log.boot1" || fail "нет записи env в журнале"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
grep -aq "EXCEPTION\|panicked" "$log" "$log.boot1" && fail "ошибка в логе ядра"
echo "ok   env: изменения — в защищённом журнале, цепочка цела"
