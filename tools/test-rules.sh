#!/usr/bin/env bash
# Правила доступа во время работы (kernel/src/rules.rs, manifests/rules.toml)
# в QEMU: без нового образа.
#   - исходящие консоль только сужает: правило манифеста убирается и
#     возвращается (работающая программа видит это без перезапуска), новый
#     адрес — отказ «только выпуском»;
#   - белый список порта программы: сужение закрывает порт хосту, добавление
#     его сети открывает;
#   - команда, после которой SSH не пустил бы сам сеанс, отклоняется;
#   - изменения на томе: после перезагрузки действуют; rules reset — снова
#     манифест; каждое изменение — запись rules в защищённом журнале;
#   - новый образ с новой меткой rules_reset отбрасывает изменения.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip rules: нет $BUN"; exit 0; }
source tools/env.sh
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
keys=out/test-rules-ssh
secrets=out/test-rules-secrets
data=out/test-rules-data.img
rm -rf "$keys" "$secrets" "$data"
mkdir -p "$keys" "$secrets/audit"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
audit_key=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
echo "$audit_key" >"$secrets/audit/key"
truncate -s 160M "$data"

source tools/qemu-server.sh
# «Сервер БД» на хосте (для гостя — 10.0.2.2).
db_port=$((HOST_PORT + 50))
free_port "$db_port"
manifest=$(mktemp)
manifest_ports manifests/rules.toml 18130 "$db_port" >"$manifest"
python3 -I -m http.server "$db_port" --bind 127.0.0.1 >/dev/null 2>&1 &
db=$!

export ROOTFS=$rootfs SECRETS=$secrets MANIFEST=$manifest MEMORY=2G CPU=max TIMEOUT=300 APP_PORT=3000 DATA_DISK=$data
cleanup() {
    rm -rf "$keys" "$secrets" "$manifest"
    kill "$db" ${qemu:-} 2>/dev/null || true
    wait ${qemu:-} 2>/dev/null || true
}
trap cleanup EXIT
app=http://127.0.0.1:$((HOST_PORT + 2))
console() {
    timeout 120 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
# Один сеанс на несколько команд (их текст — на входе).
shell() {
    timeout 120 ssh -tt -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -i "$keys/client" wsos@127.0.0.1 2>/dev/null | tr -d '\r'
}
wait_log() {
    for ((i = 0; i < $2; i++)); do
        grep -aq "$1" "$log" && return 0
        sleep 1
    done
    return 1
}
boot() {
    start_server rules
    trap cleanup EXIT # start_server ставит свою ловушку: сервер БД остался бы жить
    wait_log "app\[[0-9]*\]: load app listening" 180 || fail "программа не запустилась: $(grep -a 'app\|apps:' "$log" | tail -4)"
}
fetch_db() { curl --silent --fail --max-time 15 "$app/fetch?url=http://10.0.2.2:$db_port/"; }
reachable() { curl --silent --fail --max-time 4 "$app/whoami" >/dev/null 2>&1; }

boot
out=$(fetch_db) || fail "/fetch"
[[ $out == "status 200" ]] || fail "БД из манифеста недоступна: $out"
out=$(console outbound app del 10.0.2.2:$db_port) || fail "outbound del: $out"
grep -q "saved on the data volume" <<<"$out" || fail "изменение не сохранено на томе: $out"
out=$(fetch_db) || fail "/fetch"
[[ $out == "error EACCES"* ]] || fail "правило убрано, а программа соединяется: $out"
out=$(console outbound app add "10.0.2.2:$((db_port + 1))") && fail "консоль открыла программе новый адрес: $out"
grep -q "a new rule comes with a release" <<<"$out" || fail "нет отказа нового правила: $out"
out=$(console outbound app add 10.0.2.2:$db_port) || fail "outbound add (возврат правила манифеста): $out"
out=$(fetch_db) || fail "/fetch"
[[ $out == "status 200" ]] || fail "возвращённое правило манифеста не действует: $out"
out=$(console outbound app del 10.0.2.2:$db_port) || fail "outbound del: $out"
echo "ok   outbound: консоль убирает и возвращает правило манифеста без перезапуска программы, новый адрес — отказ"

reachable || fail "порт app закрыт до изменений"
console allow app add 192.0.2.0/24 >/dev/null || fail "allow app add"
reachable && fail "порт app открыт хосту после сужения списка"
console allow app add 10.0.2.2 >/dev/null || fail "allow app add 10.0.2.2"
reachable || fail "порт app закрыт после добавления адреса хоста"
echo "ok   белый список app: сужение закрыло порт хосту, адрес хоста открыл"

out=$(console allow ssh add 198.51.100.0/24) || fail "allow ssh add: $out"
out=$(console allow ssh del 10.0.2.0/24) && fail "SSH закрыт самому сеансу: $out"
grep -q "refused: SSH would not admit this session's address 10.0.2.2" <<<"$out" || fail "нет отказа: $out"
out=$(console allow ssh del 198.51.100.0/24) || fail "allow ssh del: $out"
out=$(console allow app del 192.0.2.0/24) || fail "allow app del: $out"
out=$(console allow app del 10.0.2.2) && fail "удалена последняя сеть списка: $out"
grep -q "the last network" <<<"$out" || fail "нет отказа на последнюю сеть: $out"
echo "ok   отказы: SSH без адреса сеанса, удаление последней сети списка"

# С3: изменение доступа к SSH — на том только после rules confirm.
out=$(console allow ssh add 198.51.100.0/24) || fail "allow ssh add: $out"
grep -q "run rules confirm within 600 s" <<<"$out" || fail "нет требования подтверждения: $out"
grep -q "saved on the data volume" <<<"$out" && fail "неподтверждённое изменение SSH сохранено: $out"
out=$(console rules) || fail "rules: $out"
grep -q "SSH access change not confirmed" <<<"$out" || fail "rules без ожидания подтверждения: $out"
# Сеанс, открытый до изменения, ничего не доказывает: он уже внутри.
out=$(printf 'allow ssh add 192.0.2.0/24\r\nrules confirm\r\nexit\r\n' | shell) || true
grep -q "this session was open before the change" <<<"$out" || fail "изменение подтвердил тот же сеанс: $out"
out=$(console allow ssh del 192.0.2.0/24) || fail "allow ssh del 192: $out"
out=$(console rules confirm) || fail "rules confirm: $out"
grep -q "saved on the data volume" <<<"$out" || fail "rules confirm не сохранил: $out"
out=$(console rules confirm) && fail "второе подтверждение принято: $out"
out=$(console allow ssh add 203.0.113.0/24) || fail "allow ssh add 203: $out"
echo "ok   С3: изменение SSH ждёт rules confirm, подтверждённое — на томе"

# Перезагрузка: изменения — с тома.
log_settled
kill $qemu
wait $qemu 2>/dev/null || true
cp "$log" "$log.boot1"
boot
wait_log "rules: [0-9]* changes over the manifest from the volume, 0 skipped" 5 || fail "изменения не прочитаны с тома: $(grep -a 'rules:' "$log" | head -3)"
out=$(fetch_db) || fail "/fetch"
[[ $out == "error EACCES"* ]] || fail "после перезагрузки убранное правило БД вернулось: $out"
out=$(console rules) || fail "rules"
grep -q "^outbound app   dns$" <<<"$out" || fail "rules: $out"
grep -q "^allow app      10.0.2.2/32$" <<<"$out" || fail "rules: $out"
grep -q "^allow ssh .*198.51.100.0/24" <<<"$out" || fail "подтверждённое изменение SSH потеряно: $out"
grep -q "203.0.113.0/24" <<<"$out" && fail "неподтверждённое изменение SSH пережило перезагрузку: $out"
echo "ok   после перезагрузки изменения действуют (с тома): $(grep -c '^  ' <<<"$out") строк; неподтверждённое изменение SSH откатилось"

out=$(console rules reset) || fail "rules reset: $out"
out=$(console rules confirm) || fail "rules confirm после reset (SSH снова как в манифесте): $out"
out=$(fetch_db) || fail "/fetch"
[[ $out == "status 200" ]] || fail "rules reset не вернул правило манифеста: $out"
reachable || fail "после reset порт app закрыт (в манифесте он открыт всем)"
echo "ok   rules reset: снова списки манифеста"

wait_log "audit: [0-9]* [0-9]* [0-9]* rules rules reset to the manifest" 30 || fail "нет записи rules reset в журнале"
cp "$log" "$log.boot2"

# Сброс без консоли: новый образ с новой меткой rules_reset отбрасывает
# изменения (например, сделанные злоумышленником с украденным ключом).
console outbound app del 10.0.2.2:$db_port >/dev/null || fail "outbound del перед сбросом"
kill $qemu
wait $qemu 2>/dev/null || true
reset_manifest=out/test-rules-reset.toml
{ echo 'rules_reset = "after-incident-1"'; cat "$manifest"; } >"$reset_manifest"
export MANIFEST=$reset_manifest
boot
wait_log "rules: 0 changes over the manifest from the volume, 1 skipped" 5 || fail "изменения не сброшены: $(grep -a 'rules' "$log" | head -3)"
log_has "rules_reset of the manifest is new" || fail "нет причины сброса в логе"
out=$(fetch_db) || fail "/fetch"
[[ $out == "status 200" ]] || fail "после сброса меткой изменение с тома осталось: $out"
echo "ok   новый образ с новой меткой rules_reset отбросил изменения с тома"

for log_file in "$log.boot1" "$log.boot2" "$log"; do
    python3 -I tools/audit-verify.py "$audit_key" "$log_file" >/dev/null || fail "цепочка журнала $log_file"
done
grep -aq "audit: [0-9]* [0-9]* [0-9]* rules outbound app add 10.0.2.2:$db_port" "$log.boot1" || fail "нет записи rules в журнале"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
grep -q "EXCEPTION\|panicked" "$log" "$log.boot1" "$log.boot2" && fail "ошибка в логе ядра"
echo "ok   rules: изменения — в защищённом журнале, цепочка цела"
