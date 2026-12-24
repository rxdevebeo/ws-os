#!/usr/bin/env bash
# Хранилище секретов программ (kernel/src/vault.rs, wsos-vault) в QEMU
# (manifests/vault.toml):
#   - значение образа (секреты развёртывания) — в /run/secrets и окружении;
#   - secret set: новое значение в /run/secrets сразу, в окружении — после
#     restart; secret del — снова значение образа;
#   - чужой процесс (задание без объявления) секрета не видит;
#   - значения нет ни в логе, ни в журнале, ни в файле тома (он зашифрован);
#   - после перезагрузки — значение с тома; новый образ с новым значением
#     побеждает значение с консоли.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip vault: нет $BUN"; exit 0; }
source tools/env.sh
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
keys=out/test-vault-ssh
secrets=out/test-vault-secrets
data=out/test-vault-data.img
rm -rf "$keys" "$secrets" "$data"
mkdir -p "$keys" "$secrets/audit" "$secrets/vault" "$secrets/program/app"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
audit_key=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
echo "$audit_key" >"$secrets/audit/key"
python3 -c 'import secrets; print(secrets.token_hex(32))' >"$secrets/vault/key"
echo 'image-pass-1' >"$secrets/program/app/db_password"
truncate -s 160M "$data"

source tools/qemu-server.sh
export ROOTFS=$rootfs SECRETS=$secrets MANIFEST=manifests/vault.toml MEMORY=2G CPU=max TIMEOUT=300 APP_PORT=3000 DATA_DISK=$data
trap 'rm -rf "$keys" "$secrets"; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
app=http://127.0.0.1:$((HOST_PORT + 2))
console() {
    timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@"
}
wait_log() {
    for ((i = 0; i < $2; i++)); do
        grep -aq "$1" "$log" && return 0
        sleep 1
    done
    return 1
}
get() { curl --silent --fail --max-time 10 "$app/$1"; }
boot() {
    start_server vault
    wait_log "app\[[0-9]*\]: vault app listening" 180 || fail "программа не запустилась: $(grep -a 'app\|vault' "$log" | tail -4)"
}
# wait_value ПУТЬ ЗНАЧЕНИЕ — ждёт ответа (перезапуск программы)
wait_value() {
    for ((i = 0; i < 30; i++)); do
        [[ $(get "$1" 2>/dev/null) == "$2" ]] && return 0
        sleep 1
    done
    return 1
}

boot
[[ $(get "secret?name=db_password") == image-pass-1 ]] || fail "/run/secrets/db_password: $(get "secret?name=db_password")"
[[ $(get "env?name=DB_PASSWORD") == image-pass-1 ]] || fail "DB_PASSWORD: $(get "env?name=DB_PASSWORD")"
# $(…) сам срезает \n: длина — отдельно. Файл секрета кончается \n, значение — нет.
[[ $(get "env?name=DB_PASSWORD" | wc -c) == 12 && $(get "secret?name=db_password" | wc -c) == 12 ]] || fail "завершающий перевод строки файла секрета дошёл до программы"
[[ $(get "secret?name=api_token") == "error ENOENT" ]] || fail "api_token без значения: $(get "secret?name=api_token")"
[[ $(get "secret?name=other") == "error ENOENT" ]] || fail "необъявленный секрет: $(get "secret?name=other")"
echo "ok   значение образа: /run/secrets и DB_PASSWORD; без значения и необъявленный — ENOENT"

out=$(console secret set app db_password <<<"console-pass-2") || fail "secret set: $out"
grep -q "saved on the data volume (encrypted)" <<<"$out" || fail "secret set: $out"
out=$(console secret set app api_token <<<"tok-3") || fail "secret set api_token: $out"
out=$(console secret set app nope <<<"x") && fail "необъявленный секрет задан: $out"
[[ $(get "secret?name=db_password") == console-pass-2 ]] || fail "новое значение не видно в /run/secrets"
[[ $(get "secret?name=api_token") == tok-3 ]] || fail "api_token: $(get "secret?name=api_token")"
[[ $(get "env?name=DB_PASSWORD") == image-pass-1 ]] || fail "окружение сменилось без перезапуска"
out=$(console restart app </dev/null) || fail "restart: $out"
wait_value "env?name=DB_PASSWORD" console-pass-2 || fail "после restart в окружении не новое значение"
out=$(console secrets </dev/null) || fail "secrets"
grep -q "^app            db_password          console     14  DB_PASSWORD$" <<<"$out" || fail "secrets: $out"
grep -q "console-pass-2\|image-pass-1\|tok-3" <<<"$out" && fail "значение в выводе secrets: $out"
echo "ok   secret set: /run/secrets сразу, окружение после restart; secrets — без значений"

out=$(console run peek </dev/null) || fail "run peek: $out"
wait_log "peek\[[0-9]*\]: peek false" 30 || fail "задание без объявления видит секрет: $(grep -a 'peek' "$log" | tail -2)"
echo "ok   задание без объявления секрета его не видит"

wait_log "audit: [0-9]* [0-9]* [0-9]* secret set app api_token 5 bytes" 30 || fail "нет записи secret в журнале"
log_lacks "console-pass-2\|image-pass-1\|tok-3" || fail "значение секрета в логе"
grep -aq "console-pass-2\|tok-3" "$data" && fail "значение секрета на томе открытым текстом"
echo "ok   значений нет ни в логе, ни в журнале, ни на томе (файл тома зашифрован)"

kill $qemu
wait $qemu 2>/dev/null || true
cp "$log" "$log.boot1"
boot
[[ $(get "secret?name=db_password") == console-pass-2 ]] || fail "после перезагрузки не значение с тома: $(get "secret?name=db_password")"
[[ $(get "env?name=DB_PASSWORD") == console-pass-2 ]] || fail "после перезагрузки DB_PASSWORD"
wait_log "vault: 2 secrets declared, 2 values from the console, volume file encrypted" 5 || fail "$(grep -a 'vault:' "$log" | head -3)"
echo "ok   после перезагрузки — значения с тома"

# Неверное значение: новый экземпляр не стартует — restart откатывает
# изменения с консоли и поднимает экземпляр с прежними (FAILURES В8).
out=$(console secret set app db_password <<<"broken") || fail "secret set broken: $out"
out=$(console env set app MODE=bad </dev/null) || fail "env set: $out"
out=$(console restart app </dev/null) || fail "restart: $out"
wait_log "vault app: bad DB_PASSWORD, exiting" 60 || fail "программа не получила неверное значение"
wait_log "apps: WARNING: restart app: app did not get ready in 60 s" 120 || fail "restart не остановлен: $(grep -a 'apps:' "$log" | tail -3)"
wait_log "vault: WARNING: app: secrets from the console reverted" 10 || fail "секреты не откатились"
wait_log "env: WARNING: app: values from the console reverted" 10 || fail "окружение не откатилось"
wait_value "env?name=DB_PASSWORD" console-pass-2 || fail "после отката DB_PASSWORD: $(get "env?name=DB_PASSWORD")"
[[ $(get "secret?name=db_password") == console-pass-2 ]] || fail "после отката /run/secrets: $(get "secret?name=db_password")"
[[ $(get "env?name=MODE") == unset ]] || fail "после отката MODE: $(get "env?name=MODE")"
wait_log "audit: [0-9]* [0-9]* [0-9]* restart-failed app" 30 || fail "нет записи restart-failed"
wait_log "audit: [0-9]* [0-9]* [0-9]* secret revert app" 30 || fail "нет записи secret revert"
[[ $(metric restart_failed) == 1 ]] || fail "restart_failed $(metric restart_failed)"
# Удачный перезапуск забывает прежние: следующий неудачный откатит только новое.
out=$(console restart app </dev/null) || fail "restart: $out"
wait_log "apps: restart app: done" 120 || fail "второй restart не закончился"
echo "ok   неверный секрет: новый экземпляр не стал готов — значения с консоли (секрет и окружение) вернулись, программа работает"

out=$(console secret del app api_token </dev/null) || fail "secret del: $out"
[[ $(get "secret?name=api_token") == "error ENOENT" ]] || fail "после del api_token виден"
wait_log "audit: [0-9]* [0-9]* [0-9]* secret del app api_token" 30 || fail "нет записи del"
# Новый образ с новым значением db_password: оно новее значения с консоли.
printf 'image-pass-4' >"$secrets/program/app/db_password"
kill $qemu
wait $qemu 2>/dev/null || true
cp "$log" "$log.boot2"
boot
[[ $(get "secret?name=db_password") == image-pass-4 ]] || fail "новое значение образа не победило: $(get "secret?name=db_password")"
log_has "vault: app/db_password: the image changed this value" || fail "нет строки о значении образа"
echo "ok   secret del — значение образа; новый образ с новым значением побеждает значение с консоли"

for log_file in "$log.boot1" "$log.boot2" "$log"; do
    python3 -I tools/audit-verify.py "$audit_key" "$log_file" >/dev/null || fail "цепочка журнала $log_file"
done
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
grep -q "EXCEPTION\|panicked" "$log" "$log.boot1" "$log.boot2" && fail "ошибка в логе ядра"
echo "ok   vault: журнал цел"
