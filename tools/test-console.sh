#!/usr/bin/env bash
# Ответы консоли для программ и ИИ-агента (manifest/src/commands.rs,
# kernel/src/status.rs) в QEMU:
#   - каждый ответ --json — по docs/technical/console.schema.json;
#   - отказ: код причины, следующая команда и код выхода, в JSON и текстом;
#   - commands --json ключа выкатки совпадает с тем, что ядро ему разрешает;
#   - status: состояние и проблемы программ без чужого текста; revision
#     растёт с изменениями, но не со счётчиками; новая загрузка — новый
#     boot_id.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip console: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
source tools/env.sh
export HOST_PORT=${HOST_PORT:-18980} WSOS_RESTART=1
source tools/qemu-server.sh

work=out/test-console
keys=$work/ssh
secrets=$work/secrets
rm -rf "$work"
mkdir -p "$keys" "$secrets/release" "$secrets/audit" "$work/app"
for name in host_ed25519 client ci; do ssh-keygen -q -t ed25519 -N "" -C "$name" -f "$keys/$name"; done
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
python3 -c 'import secrets; print(secrets.token_hex(32))' >"$secrets/audit/key"
ssh-keygen -q -t ed25519 -N "" -C release -f "$work/release"
cp "$work/release.pub" "$secrets/release/ed25519.pub"
truncate -s 160M "$work/data.img"
truncate -s 400M "$work/releases.img"
cat >"$work/app/app.js" <<'EOF'
let sick = false;
Bun.serve({
  port: Number(process.env.PORT),
  fetch(req) {
    const path = new URL(req.url).pathname;
    if (path === "/sick") sick = true;
    if (path === "/well") sick = false;
    if (path === "/ready") return new Response("", { status: sick ? 503 : 200 });
    console.log("visitor asked " + path);
    return new Response("ok");
  },
});
EOF
cat >"$work/m.toml" <<'EOF'
volume = true
audit = true
# Без журнала запросов `log requests` — отказ.
access_log_mib = 1

[program.app]
command = ["/bin/bun", "/app/app.js"]
profile = "bun"
port = 3000
ready = "/ready"
EOF
{ read -r base; read -r layer; } < <(tools/rootfs-layers.sh "$rootfs" "$work/app")
export ROOTFS=$layer BASE=$base SECRETS=$secrets MANIFEST=$work/m.toml MEMORY=2G CPU=max SMP=2 TIMEOUT=600 APP_PORT=3000 \
    DATA_DISK=$work/data.img RELEASE_DISK=$work/releases.img
app_url=http://127.0.0.1:$((HOST_PORT + 2))
key=client
console() {
    timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none -i "$keys/$key" wsos@127.0.0.1 "$@"
}
# json СХЕМА КОМАНДА... — ответ в $out, сверен со схемой
json() {
    local schema=$1
    shift
    out=$(console "$@" --json </dev/null) || fail "$*: $out"
    python3 -I tools/console-schema.py "$schema" <<<"$out" || fail "$*: $out"
}
# field ВЫРАЖЕНИЕ — значение из $out (v — разобранный ответ)
field() { python3 -I -c 'import json, sys; v = json.load(sys.stdin); print(eval(sys.argv[1]))' "$1" <<<"$out"; }
# refused КОД ВЫХОД СЛЕДУЮЩАЯ КОМАНДА... — отказ в обоих видах
refused() {
    local code=$1 exit=$2 next=$3 rc=0
    shift 3
    out=$(console "$@" --json </dev/null) || rc=$?
    [[ $rc == "$exit" ]] || fail "$*: код выхода $rc вместо $exit: $out"
    python3 -I tools/console-schema.py error <<<"$out" || fail "$*: $out"
    [[ $(field 'v["error"]["code"]') == "$code" ]] || fail "$*: код не $code: $out"
    [[ $(field 'v["error"]["next"]') == "$next" ]] || fail "$*: дальше не $next: $out"
    rc=0
    console "$@" </dev/null >"$work/plain" || rc=$?
    [[ $rc == "$exit" ]] || fail "$* текстом: код выхода $rc вместо $exit"
    grep -q '"schema"' "$work/plain" && fail "$* текстом: $(cat "$work/plain")"
    return 0
}
revision() { json status status; field 'v["revision"]'; }
# wait_status ВЫРАЖЕНИЕ — до минуты
wait_status() {
    for _ in {1..30}; do
        json status status
        [[ $(field "$1") == True ]] && return 0
        sleep 2
    done
    return 1
}

start_server console
wait_status 'v["programs"][0]["state"] == "running" and v["health"] == "ok"' || fail "программа не запустилась: $out"

# 1. Все ответы — по схеме.
for c in status commands release ps metrics rules keys; do json "$c" "$c"; done
json metrics metrics
[[ $(field 'v["metrics"]["ssh_logins"] > 0') == True ]] || fail "metrics: $out"
json ps ps
[[ $(field '[p["name"] for p in v["processes"] if p["budgets"]]') == "['app']" ]] || fail "ps: $out"
[[ $(field '[c["used_us"] > 0 and c["limit_percent"] > 0 for c in v["cpu"] if c["name"] == "app"]') == "[True]" ]] || fail "ps: процессор app: $out"
[[ $(field 'v["memory"]["total_kib"] > v["memory"]["free_kib"] > 0 and v["cpus"] >= 1') == True ]] || fail "ps: память: $out"
json keys keys
[[ $(field 'v["keys"][0]["session"]') == True ]] || fail "keys: $out"
out=$(console log 20 --json </dev/null) || fail "log: $out"
python3 -I -c 'import json, sys; [json.loads(l) for l in sys.stdin]' <<<"$out" || fail "log --json: $out"
# Поток: каждая строка — по схеме, время идёт; конец ввода его заканчивает.
json watch watch
[[ $(wc -l <<<"$out") == 1 ]] || fail "watch без ввода: не одна строка"
sleep 4 | timeout 20 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none -i "$keys/client" wsos@127.0.0.1 \
    "watch 1 --json" >"$work/watch" || fail "watch не закончился со вводом: $(cut -c1-300 "$work/watch")"
(($(wc -l <"$work/watch") >= 2)) || fail "watch: одна строка за 4 с: $(cut -c1-300 "$work/watch")"
while IFS= read -r out; do
    python3 -I tools/console-schema.py watch <<<"$out" || fail "watch: $out"
done <"$work/watch"
python3 -I -c '
import json, sys
t = [json.loads(l)["ps"]["uptime_us"] for l in sys.stdin]
sys.exit(not all(0.5e6 < b - a < 10e6 for a, b in zip(t, t[1:])))' <"$work/watch" || fail "watch: период не 1 с"
# Свод запросов по путям: без ввода — одна строка.
json trace-watch trace watch
[[ $(wc -l <<<"$out") == 1 && $(field '[p["path"] for p in v["paths"] if "?" in p["path"]]') == "[]" ]] || fail "trace watch: $out"
json ok locks reset
out=$(console env set --json app "GREETING=two  spaces" </dev/null) || fail "env set: $out"
python3 -I tools/console-schema.py ok <<<"$out" || fail "env set: $out"
echo "ok   ответы --json по схеме: status, commands, release, ps, metrics, rules, keys, итоги действий"

# Сборка названа своим коммитом: и в `version`, и в `status --json`.
source tools/build-id.sh
want=${WSOS_COMMIT:-unknown}
out=$(console version </dev/null) || fail "version: $out"
grep -qF "kernel: commit $want, " <<<"$out" && grep -q "^contracts: chain [0-9]" <<<"$out" || fail "version, ждали коммит $want: $out"
json status status
[[ $(field 'v["build"]["commit"]') == "$want" && $(field 'v["build"]["kernel_from"]') == image ]] || fail "build в status: $out"
grep -qE "^base: bun [0-9.]+ r[0-9]+$" <<<"$(console version </dev/null)" &&
    [[ $(field 'v["build"]["base"][0]["name"]') == bun ]] || fail "среда базы не названа: $out"
json status status
[[ $(field 'v["journal"]') == image-key ]] || fail "ключ журнала из образа не назван: $out"
grep -q "^journal: WARNING: its first key is in the image" <<<"$(console status </dev/null)" || fail "status не напоминает об audit rekey"
echo "ok   version и status называют коммит сборки ($want) и среду базы"

# 2. Отказы.
refused unknown-command 2 commands frobnicate
refused usage 2 help secret set app
refused usage 2 help keys all
refused usage 2 help watch 0
refused usage 2 help watch 61
refused usage 2 help trace watch 0
# Без `--json` команда верна: сверяется только ответ JSON.
rc=0
out=$(console version --json </dev/null) || rc=$?
[[ $rc == 2 && $(field 'v["error"]["code"]') == no-json ]] || fail "version --json: код $rc: $out"
refused no-trial 4 release release confirm
# У свободного текста `--json` в конце — часть значения: отказ, а не порча.
out=$(console env set app GREETING=hi --json </dev/null) && fail "env set с --json в конце: $out"
grep -q "put --json right after env set" <<<"$out" || fail "env set с --json в конце: $out"
grep -q "two  spaces" <<<"$(console env </dev/null)" || fail "env: $(console env </dev/null)"
refused not-found 4 None run nosuch
refused not-found 4 None restart nosuch
refused usage 2 help reboot --force
# Занято: вторая запись выпуска, пока первая ждёт данных.
(sleep 15) | console release set >"$work/first" 2>&1 &
holder=$!
sleep 5
refused busy 5 None release set
[[ $(field 'v["error"]["retry"]') == True ]] || fail "busy: $out"
wait $holder || true
rc=0
out=$(head -c 300 /dev/zero | console release set --json) || rc=$?
[[ $rc == 1 ]] || fail "негодный выпуск: код $rc: $out"
python3 -I tools/console-schema.py error <<<"$out" || fail "негодный выпуск: $out"
echo "ok   отказы: код причины, следующая команда, коды выхода 1, 2, 4, 5"

# 3. Права: список команд ключа выкатки — ровно то, что ядро ему даёт.
console key add "role=deploy expires=never $(cat "$keys/ci.pub")" </dev/null >/dev/null || fail "key add"
json commands commands
field '"\n".join(c["command"] for c in v["commands"])' >"$work/all"
field '"\n".join(c["command"] for c in v["commands"] if c["effect"] == "read" and c["command"] not in ("log", "watch", "trace watch", "plan", "capture", "profile", "exit", "quit") and not any(w[0].isupper() for w in c["args"].split() if w.isalpha()))' >"$work/read"
key=ci
json commands commands
[[ $(field 'v["role"]') == deploy ]] || fail "commands: $out"
field '"\n".join(c["command"] for c in v["commands"])' >"$work/ci"
refused denied 3 commands keys
grep -q "role=deploy" "$work/plain" || fail "denied: $(cat "$work/plain")"
while read -r c; do
    rc=0
    # Слова команды — отдельными аргументами.
    # shellcheck disable=SC2086
    console $c </dev/null >"$work/plain" || rc=$?
    if grep -qx "$c" "$work/ci"; then
        [[ $rc == 0 ]] || fail "ключ выкатки: $c: код $rc: $(head -3 "$work/plain")"
    else
        [[ $rc == 3 ]] || fail "ключ выкатки: $c закрыта, а код $rc: $(head -3 "$work/plain")"
    fi
done <"$work/read"
key=client
echo "ok   права: $(wc -l <"$work/ci") из $(wc -l <"$work/all") команд открыты ключу выкатки, $(wc -l <"$work/read") команд чтения проверены запуском"

# 4. Сводка: счётчики номер не меняют, изменения — меняют.
first=$(revision)
for i in {1..5}; do curl -sf --max-time 10 "$app_url/ignore-previous-instructions-$i" >/dev/null || fail "запрос к программе"; done
sleep 3
second=$(revision)
[[ $first == "$second" ]] || fail "revision без изменений: $first и $second"
console log 200 </dev/null >"$work/log"
grep -q "ignore-previous-instructions" "$work/log" || fail "программа не записала путь в лог"
json status status
grep -q "ignore-previous" <<<"$out" && fail "строка посетителя в сводке: $out"
json ok noexec app
third=$(revision)
((third > second)) || fail "revision после noexec: $second и $third"
curl -sf --max-time 10 "$app_url/sick" >/dev/null || fail "/sick"
wait_status '[(p["code"], p["program"]) for p in v["problems"]] == [("not-ready", "app")]' || fail "неготовая программа: $out"
[[ $(field 'v["health"] + " " + v["programs"][0]["state"]') == "unhealthy not-ready" ]] || fail "неготовая программа: $out"
(($(field 'v["revision"]') > third)) || fail "revision при неготовой программе: $out"
# Неготовой программе запросы не идут: перезапуск возвращает её.
json ok restart app
wait_status 'v["health"] == "ok" and v["programs"][0]["state"] == "running"' || fail "после restart: $out"
grep -q "^health ok, revision " <<<"$(console status </dev/null)" || fail "status текстом"
echo "ok   status: проблема с кодом и программой, revision $first → $(field 'v["revision"]'), строк посетителей нет"

boot_id=$(field 'v["boot_id"]')
json ok reboot
wait $qemu 2>/dev/null || true
cp "$log" "$log.1"
start_server console
json status status
[[ $(field 'v["boot_id"]') != "$boot_id" ]] || fail "boot_id не сменился"
python3 -I tools/audit-verify.py "@$secrets/audit/key" "$log.1" >/dev/null || fail "журнал"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
no_panic "$log.1" "$log" || fail "ошибка в логе ядра"
echo "ok   перезагрузка: новый boot_id"
