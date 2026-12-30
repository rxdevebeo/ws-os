#!/usr/bin/env bash
# Конфиги программ с консоли (config set, kernel/src/configs.rs) в QEMU:
#   - правка проходит config_check и перезапуск, программа её видит, но не
#     пишет; config get отдаёт файл как есть; в журнале текста нет;
#   - проверка: код не 0 и config_check_error — отказ, программа не тронута;
#   - программа не поднялась (с port и только с listen) — прежний файл;
#   - питание пропало, пока программа перезапускается с новым файлом: после
#     загрузки — прежний;
#   - чужой отпечаток, чужой файл, ключ выкатки — отказ;
#   - выпуск с другим файлом: отказ с именем; --config keep и release; откат
#     возвращает правку; правка переживает перезагрузку; config reset;
#   - тот же текст в выпуске, правка между записью и переключением;
#   - state diff видит чужую правку, state apply её не трогает; rules_reset
#     отбрасывает правки.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
export HOST_PORT=${HOST_PORT:-18990} WSOS_RESTART=1
source tools/qemu-server.sh
work=out/test-configs
keys=$work/ssh
secrets=$work/secrets
rm -rf "$work"
mkdir -p "$keys" "$secrets/release" "$secrets/audit" "$work/base/bin" "$work"/{v1,v2}
for k in host_ed25519 client deploy; do ssh-keygen -q -t ed25519 -N "" -f "$keys/$k"; done
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
python3 -c 'import secrets; print(secrets.token_hex(32))' >"$secrets/audit/key"
ssh-keygen -q -t ed25519 -N "" -C release -f "$work/release"
cp "$work/release.pub" "$secrets/release/ed25519.pub"
gcc -Wall -Wextra -Werror -O2 -static userland/c/config-app.c -o "$work/base/bin/config-app"
for v in 1 2; do
    printf 'release %s\n# second line\n' "$v" >"$work/v$v/web.conf"
    echo "db 1" >"$work/v$v/db.conf"
    echo "reader 1" >"$work/v$v/reader.conf"
done
cat >"$work/m.toml" <<'TOML'
volume = true
audit = true

[program.web]
command = ["/bin/config-app", "serve", "web", "/app/web.conf"]
profile = "python"
port = 3000
outbound = ["10.0.2.2:9"]
config = ["/app/web.conf"]
config_check = ["/bin/config-app", "check", "/app/web.conf"]
config_check_error = "[ERROR]"

[program.db]
command = ["/bin/config-app", "serve", "db", "/app/db.conf", "3306"]
profile = "python"
listen = ["3306"]
config = ["/app/db.conf"]

[program.reader]
command = ["/bin/config-app", "serve", "reader", "/app/reader.conf", "3307"]
profile = "python"
listen = ["3307"]
data = "db"
data_read_only = true
config = ["/app/reader.conf"]
config_check = ["/bin/config-app", "check", "/app/reader.conf"]
TOML
mkdir -p "$work/layer"
cp -a "$work/v1" "$work/layer/app"
mkdir -p "$work/layer2"
cp -a "$work/v2" "$work/layer2/app"
truncate -s 160M "$work/data.img"
truncate -s 200M "$work/releases.img"
export ROOTFS=$work/layer BASE=$work/base SECRETS=$secrets MANIFEST=$work/m.toml MEMORY=2G CPU=max SMP=2 TIMEOUT=600 \
    APP_PORT=3000 DATA_DISK=$work/data.img RELEASE_DISK=$work/releases.img
cleanup() {
    kill "${qemu:-}" 2>/dev/null || true
    wait "${qemu:-}" 2>/dev/null || true
    rm -rf "$keys"
}
as() { # as КЛЮЧ команда… — данные из stdin
    local key=$1
    shift
    timeout 200 ssh -F /dev/null -p $((HOST_PORT + 1)) -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none -i "$keys/$key" wsos@127.0.0.1 "$@"
}
console() { as client "$@" </dev/null; }
set_config() { printf '%s\n' "$3" | as client config set "$1" "$2" "${@:4}"; }
deploy() { # deploy КЛЮЧ ВЕРСИЯ [флаги]
    local key=$1 v=$2
    shift 2
    WSOS_SSH_KEY=$keys/$key WSOS_SSH_PORT=$((HOST_PORT + 1)) WSOS_SSH_INSECURE=1 WSOS_RELEASE_KEY=$work/release \
        tools/wsos deploy wsos@127.0.0.1 --untested --live --manifest "$work/m.toml" --base "$work/base" --app "$work/$v" "$@" 2>&1
}
app=http://127.0.0.1:$((HOST_PORT + 2))
answers() { # answers ТЕКСТ [СЕКУНД]
    local end=$((SECONDS + ${2:-60})) got
    until got=$(curl -s --max-time 5 "$app/") && [[ $got == "$1" ]]; do
        ((SECONDS < end)) || fail "ответ «$got» вместо «$1»"
        sleep 0.3
    done
}

start_server configs
trap cleanup EXIT
answers "release 1" 120
out=$(console config) || fail "config: $out"
[[ $(grep -c " release .* /app/" <<<"$out") == 3 ]] || fail "config: $out"
log_has 'web: config "release 1", write: Permission denied' || fail "файл выпуска открыт на запись"

out=$(set_config web /app/web.conf "edited 1") || fail "config set: $out"
[[ $out == *"config_check: ok"*"web restarted with it"* ]] || fail "config set: $out"
answers "edited 1"
[[ $(console config get web /app/web.conf) == "edited 1" ]] || fail "config get"
console config get web /app/web.conf --release | cmp - "$work/v1/web.conf" || fail "config get --release"
log_has 'web: config "edited 1", write: Permission denied' || fail "правка открыта программе на запись"
log_settled
log_lacks "setting-1 = 0" || fail "вывод проверки попал в журнал"
grep -q "edited 1" <<<"$(grep -a "config set\|set web" "$log")" && fail "текст конфига в журнале"
grep -q "config web /app/web.conf: edited" <<<"$(console status)" || fail "status не говорит о правке"
grep -q "^have config web /app/web.conf SHA256:" <<<"$(console state export)" || fail "state export"
echo "ok   правка проверена, программа перезапущена и файл только читает"

edit="tools/wsos config edit wsos@127.0.0.1 web /app/web.conf"
out=$(WSOS_SSH_KEY=$keys/client WSOS_SSH_PORT=$((HOST_PORT + 1)) WSOS_SSH_INSECURE=1 VISUAL= EDITOR="sed -i s/edited/changed/" \
    timeout 200 script -qec "$edit" /dev/null <<<y) || fail "config edit: $out"
[[ $out == *"-edited 1"*"+changed 1"*"web restarted with it"* ]] || fail "config edit: $out"
answers "changed 1"
compgen -G "${TMPDIR:-/tmp}/wsos-config-*" >/dev/null && fail "config edit оставил файл"
set_config web /app/web.conf "edited 1" >/dev/null || fail "edited 1"
answers "edited 1"
out=$(set_config reader /app/reader.conf "reader 2") || fail "reader: $out"
[[ $out == *"config_check: ok"* ]] || fail "проверка программы с чужой /data: $out"
echo "ok   wsos config edit: редактор, разница, отправка"

pid=$(console ps | awk '$1 == "web" { print $2 }')
out=$(set_config web /app/web.conf "bad 1") && fail "плохой файл принят: $out"
[[ $out == *"exit code 1"*"unknown directive: bad 1"* ]] || fail "bad: $out"
out=$(set_config web /app/web.conf "warn 1") && fail "файл с [ERROR] принят: $out"
[[ $out == *"config_check_error"*"[ERROR] value out of range"* ]] || fail "warn: $out"
[[ $(console ps | awk '$1 == "web" { print $2 }') == "$pid" ]] || fail "отказ проверки перезапустил программу"
answers "edited 1"
echo "ok   отказ проверки программу не трогает"

out=$(set_config web /app/web.conf "crash 1") && fail "упавшая web: $out"
[[ $out == *"did not come up"* ]] || fail "crash web: $out"
answers "edited 1" 90
out=$(set_config db /app/db.conf "db 2") || fail "db: $out"
out=$(set_config db /app/db.conf "crash 2") && fail "упавшая db: $out"
[[ $out == *"did not come up"* ]] || fail "crash db: $out"
[[ $(console config get db /app/db.conf) == "db 2" ]] || fail "db: прежний файл не вернулся"
for ((i = 0; i < 60; i++)); do
    [[ $(grep -a 'db: config "' "$log" | tail -1) == *'"db 2"'* ]] && break
    sleep 1
done
((i < 60)) || fail "db не поднялась с прежним файлом"
echo "ok   программа не поднялась — прежний файл, и без внешнего порта"

out=$(set_config web /app/web.conf "x" --from "$(printf '0%.0s' {1..64})") && fail "чужой отпечаток: $out"
[[ $out == *"has changed since"* ]] || fail "--from: $out"
set_config web /app/other "x" >/dev/null && fail "файл не из config принят"
out=$(console "key add role=deploy expires=never $(cat "$keys/deploy.pub")") || fail "key add: $out"
for c in "config" "config get web /app/web.conf" "config reset web /app/web.conf"; do
    out=$(as deploy "$c" </dev/null) && fail "ключ выкатки: $c"
    [[ $out == *denied* ]] || fail "ключ выкатки, $c: отказ не по правам: $out"
done
out=$(deploy deploy v2) && fail "выпуск с другим конфигом принят: $out"
[[ $out == *"web /app/web.conf"* && $out != *"db /app"* && $out != *"edited 1"* ]] || fail "конфликт: $out"
out=$(deploy deploy v2 --config release) && fail "ключ выкатки выбрал за владельца: $out"
[[ $out == *"no right to this command"* ]] || fail "отказ не по правам: $out"
answers "edited 1"
echo "ok   конфликт с выпуском — отказ до записи, ключ выкатки не выбирает"

out=$(deploy client v2 --config keep) || fail "--config keep: $out"
[[ $out == *"db /app/db.conf: the edit from the console stays"* ]] || fail "keep: $out"
answers "edited 1"
[[ $(console config get web /app/web.conf --release | head -1) == "release 2" ]] || fail "работает не v2"
console config reset web /app/web.conf >/dev/null || fail "config reset"
answers "release 2"
out=$(console release rollback) || fail "rollback: $out"
answers "edited 1"
echo "ok   --config keep, config reset и откат: у выпуска своя правка"

# Отказ после разбора выпуска (его базы на сервере нет) выбора не записывает.
cp -r "$work/base" "$work/base2"
echo other >"$work/base2/other"
mkdir -p "$work/refused/app"
cp "$work"/v2/* "$work/refused/app/"
tools/wsos bundle "$work/refused.img" --rootfs "$work/refused" --base "$work/base2" --manifest "$work/m.toml" >/dev/null || fail "bundle"
tools/wsos sign "$work/refused.img" --key "$work/release" --namespace wsos-release >/dev/null || fail "sign"
out=$(cat "$work/refused.img.sig" "$work/refused.img" | as client release set --config release 2>&1) && fail "выпуск без базы принят: $out"
[[ $out == *"is not on the server"* ]] || fail "отказ не из-за базы: $out"
out=$(deploy deploy v2) && fail "отказанный выпуск решил за владельца: $out"
[[ $out == *"web /app/web.conf"* ]] || fail "конфликт после отказа: $out"
echo "ok   отказанный release set прежних решений не меняет"

# Выбор — о той правке, которую видел: пока ждали базу, её сменили.
rm -f "$work/changed"
{ cat "$work/refused.img.sig" "$work/refused.img"
    # Правки сверяются с выпуском, когда пришло начало базы.
    head -c 1000 "$work/refused.img.base"
    for ((i = 0; i < 300; i++)); do [[ -e $work/changed ]] && break; sleep 1; done
    tail -c +1001 "$work/refused.img.base"; } | as client release set --config keep >"$work/late.out" 2>&1 &
late=$!
sleep 10
set_config web /app/web.conf "edited 2" >/dev/null || fail "правка во время заливки"
touch "$work/changed"
wait "$late" && fail "выбор по прежней правке принят: $(cat "$work/late.out")"
grep -q "config web /app/web.conf was changed while the release was being stored: repeat the command" "$work/late.out" ||
    fail "правка во время заливки: $(cat "$work/late.out")"
set_config web /app/web.conf "edited 1" >/dev/null || fail "прежняя правка"
answers "edited 1"
echo "ok   правка, сменившаяся во время заливки, требует нового выбора"

# Файл прошёл проверку, но программа с ним не встаёт: перезапуск ещё идёт.
set_config web /app/web.conf "crash 3" >"$work/cut.out" 2>&1 &
cut=$!
log_has 'web: config "crash 3"' || fail "программа не видела новый файл"
sleep 2
grep -aq "config files reverted" <(tail -n 5 "$log") && fail "питание пропало поздно: файл уже возвращён"
kill -9 "$qemu"
wait "$qemu" 2>/dev/null || true
wait "$cut" && fail "правка принята, хотя питание пропало: $(cat "$work/cut.out")"
mv "$log" "$log.boot1"
start_server configs out/test-configs.img
trap cleanup EXIT
answers "edited 1" 120
[[ $(console config get web /app/web.conf) == "edited 1" ]] || fail "на томе непроверенный файл"
echo "ok   питание пропало во время проверки перезапуском — в работе прежний файл"
out=$(set_config web /app/web.conf "edited 3" --no-restart) || fail "--no-restart: $out"
answers "edited 1"
console restart web >/dev/null || fail "restart"
answers "edited 3"
out=$(deploy client v2 --config release) || fail "--config release: $out"
answers "release 2"
echo "ok   правка пережила перезагрузку, --config release берёт файл выпуска"

console state export >"$work/state" || fail "state export"
sed 's|^\(have config db .*SHA256:\).*|\1'"$(printf 'a%.0s' {1..64})"'|' "$work/state" >"$work/state.other"
out=$(as client state diff <"$work/state.other") || true
[[ $out == *"config db /app/db.conf"* ]] || fail "state diff не видит чужую правку: $out"
as client state apply <"$work/state.other" >/dev/null || fail "state apply"
[[ $(console config get db /app/db.conf) == "db 2" ]] || fail "state apply изменил конфиг"
echo "ok   state diff видит правку, state apply её не трогает"

# Выпуск с текстом правки; затем правка между записью и переключением.
cp -r "$work/v2" "$work/v3"
echo "edited 4" >"$work/v3/web.conf"
set_config web /app/web.conf "edited 4" >/dev/null || fail "edited 4"
console release confirm >/dev/null || fail "release confirm"
out=$(deploy client v3) || fail "тот же текст: $out"
[[ $out == *"web /app/web.conf: the release has the same text"* ]] || fail "same: $out"
answers "edited 4"
grep -q "^web .* release " <<<"$(console config)" || fail "правка не снята: $(console config)"
console release confirm >/dev/null || fail "release confirm v3"
rel=$work/v2.img
tools/wsos bundle "$rel" --rootfs "$work/layer2" --base "$work/base" --manifest "$work/m.toml" >/dev/null || fail "bundle"
tools/wsos sign "$rel" --key "$work/release" --namespace wsos-release >/dev/null || fail "sign"
cat "$rel.sig" "$rel" | as client release set >/dev/null || fail "release set"
set_config web /app/web.conf "edited 5" >/dev/null || fail "edited 5"
out=$(console release live) && fail "переключение не увидело правку: $out"
[[ $out == *"web /app/web.conf"* ]] || fail "release live: $out"
answers "edited 5"
out=$(console release live --config keep) || fail "release live --config keep: $out"
[[ $out == *"config web /app/web.conf: the edit from the console is kept"* ]] || fail "release live молчит о выборе: $out"
answers "edited 5"
[[ $(console config get web /app/web.conf --release | head -1) == "release 2" ]] || fail "работает не v2"
echo "ok   тот же текст снимает правку; правка после записи выпуска замечена"

# Тот же ответ на остальных ветках: выше db и reader заменены на месте и удачно.
sed '/^\[program\.db\]/,$d' "$work/m.toml" >"$work/web.toml"
cat >"$work/bad" <<'TOML'

[program.bad]
command = ["/bin/config-app", "check", "/app/no-such.conf"]
profile = "python"
listen = ["3399"]
restart = false
TOML
cat "$work/m.toml" "$work/bad" >"$work/place-bad.toml"
cat "$work/web.toml" "$work/bad" >"$work/web-bad.toml"
choose() { # choose МАНИФЕСТ ПРАВКА — записать выпуск, сменить правку, включить
    rel=$work/$1.img
    console release confirm >/dev/null 2>&1 || true
    console config reset web /app/web.conf >/dev/null || fail "$1, config reset"
    answers "release 2"
    tools/wsos bundle "$rel" --rootfs "$work/layer" --base "$work/base" --manifest "$work/$1.toml" >/dev/null || fail "$1, bundle"
    tools/wsos sign "$rel" --key "$work/release" --namespace wsos-release >/dev/null || fail "$1, sign"
    out=$(cat "$rel.sig" "$rel" | as client release set) || fail "$1, release set: $out"
    set_config web /app/web.conf "$2" >/dev/null || fail "$2"
    answers "$2"
    console release live --config keep
}
kept="config web /app/web.conf: the edit from the console is kept"
out=$(choose place-bad "edited 6") && fail "выпуск с падающей программой включён: $out"
[[ $out == *"the running release serves again"*"$kept"* ]] || fail "неудачная замена на месте молчит о выборе: $out"
answers "edited 6"
# О правках программ, которых в выпуске нет, он тоже спросил бы.
for f in db reader; do console config reset $f /app/$f.conf >/dev/null || fail "config reset $f"; done
out=$(choose web-bad "edited 7") && fail "выпуск с падающей программой включён: $out"
[[ $out == *"the running one keeps serving"*"$kept"* ]] || fail "неудачная подмена молчит о выборе: $out"
answers "edited 7"
out=$(choose web "edited 8") || fail "подмена без замены на месте: $out"
[[ $out == *"$kept"* && $out != *"in place"* ]] || fail "подмена молчит о выборе: $out"
answers "edited 8"
echo "ok   release live называет выбор и при обычной подмене, и при неудачной"

kill "$qemu"
wait "$qemu" 2>/dev/null || true
mv "$log" "$log.boot2"
sed -i '1i rules_reset = "one"' "$work/m.toml"
# Новый образ без сохранённых выпусков: иначе запустился бы v2 без метки.
rm "$work/releases.img"
truncate -s 200M "$work/releases.img"
start_server configs
trap cleanup EXIT
answers "release 1" 120
log_settled
[[ $(grep -ac "web /app/web.conf: the edit from the console is dropped" "$log") == 1 ]] || fail "сброс записан не один раз"
[[ $(console config get db /app/db.conf) == "db 1" ]] || fail "rules_reset не отбросил правку"
log_has "web /app/web.conf: the edit from the console is dropped" || fail "нет строки о сброшенной правке"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
no_panic "$log" "$log.boot1" "$log.boot2" || fail "ошибка в логе ядра"
echo "ok   rules_reset отбрасывает правки"
