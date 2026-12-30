#!/usr/bin/env bash
# Предложение и подтверждение (manifest/src/proposals.rs,
# kernel/src/proposals.rs) в QEMU:
#   - ключ агента предлагает, команда не выполняется; последствия называет
#     сервер, чужой текст — в кавычках, управляющие символы не принимаются;
#   - отказ: свой ключ, ключ без права на команду, неверный код, повтор,
#     изменившееся состояние, переполнение, неподходящая команда;
#   - подтверждение администратором выполняет команду, агент видит итог;
#   - новый текст конфига: человек видит разницу до решения, автор без права на
#     файл — нет; проверку config_check не прошёл — файл прежний;
#   - перезагрузка снимает предложения; обе стороны — в журнале.
# Истёкший срок — в тестах крейта (manifest/tests/proposals.rs).
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip propose: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
source tools/env.sh
export HOST_PORT=${HOST_PORT:-19080} WSOS_RESTART=1
source tools/qemu-server.sh

work=out/test-propose
keys=$work/ssh
secrets=$work/secrets
rm -rf "$work"
mkdir -p "$keys" "$secrets/audit" "$work/app"
for name in host_ed25519 client agent ci; do ssh-keygen -q -t ed25519 -N "" -C "$name" -f "$keys/$name"; done
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
python3 -c 'import secrets; print(secrets.token_hex(32))' >"$secrets/audit/key"
truncate -s 160M "$work/data.img"
cat >"$work/app/app.js" <<'EOF'
Bun.serve({ port: Number(process.env.PORT), fetch: () => new Response(String(process.pid)) });
EOF
cat >"$work/m.toml" <<'EOF'
volume = true
audit = true

[program.app]
command = ["/bin/bun", "/app/app.js"]
profile = "bun"
port = 3000
config = ["/app/app.conf"]
config_check = ["/bin/bun", "/app/check.js"]
EOF
echo one >"$work/app/app.conf"
cat >"$work/app/check.js" <<'EOF'
const text = await Bun.file("/app/app.conf").text();
if (text.includes("broken")) { console.error("app.conf: broken"); process.exit(1); }
EOF
{ read -r base; read -r layer; } < <(tools/rootfs-layers.sh "$rootfs" "$work/app")
export ROOTFS=$layer BASE=$base SECRETS=$secrets MANIFEST=$work/m.toml MEMORY=2G CPU=max SMP=2 TIMEOUT=600 APP_PORT=3000 \
    DATA_DISK=$work/data.img
# Данные команды — файл $data.
data=/dev/null
as() {
    local key=$1
    shift
    timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none -i "$keys/$key" wsos@127.0.0.1 "$@" <"$data"
}
field() { python3 -I -c 'import json, sys; v = json.load(sys.stdin); print(eval(sys.argv[1]))' "$1" <<<"$out"; }
list() {
    out=$(as "$1" proposals --json) || fail "proposals: $out"
    python3 -I tools/console-schema.py proposals <<<"$out" || fail "proposals: $out"
}
# refused КОД КЛЮЧ КОМАНДА...
refused() {
    local code=$1 key=$2
    shift 2
    out=$(as "$key" "$@") && fail "$key: $*: выполнено: $out"
    grep -q "^code: $code" <<<"$out" || fail "$key: $*: нет кода $code: $out"
}
propose() {
    out=$(as agent propose "$@") || fail "propose $*: $out"
    n=$(sed -n 's/^proposal \([0-9]*\): waiting.*/\1/p' <<<"$out")
    code=$(sed -n 's/.*ssh HOST approve [0-9]* \([0-9a-f]*\)$/\1/p' <<<"$out")
    [[ -n $n && -n $code ]] || fail "propose $*: $out"
}
app=http://127.0.0.1:$((HOST_PORT + 2))
answers() {
    for _ in {1..60}; do
        pid=$(curl -sf --max-time 5 "$app/") && return 0
        sleep 1
    done
    fail "программа не отвечает"
}

start_server propose
answers
as client key add "role=agent $(cat "$keys/agent.pub")" >/dev/null || fail "key add agent"
as client key add "role=deploy expires=never $(cat "$keys/ci.pub")" >/dev/null || fail "key add ci"

# 1. Предложение ничего не выполняет.
refused denied agent restart app
before=$pid
# Управляющие символы в команде консоль не принимает вовсе.
out=$(as agent propose restart app --why "$(printf 'web hangs \033[2Jplease')") && fail "принят управляющий символ: $out"
grep -q "control or invisible characters in the command" <<<"$out" || fail "управляющий символ: $out"
propose restart app --why 'web hangs [2Jplease'
grep -q "^  - restarts programs" <<<"$out" && grep -q "program app: running, 1 of 1" <<<"$out" || fail "последствия: $out"
grep -q 'it says:  "web hangs \[2Jplease"' <<<"$out" || fail "пояснение: $out"
sleep 2
answers
[[ $pid == "$before" ]] || fail "предложение выполнено без подтверждения"
list client
[[ $(field '[(p["state"], p["command"], p["own"]) for p in v["proposals"]]') == "[('waiting', 'restart app', False)]" ]] || fail "proposals: $out"
echo "ok   предложение ждёт, последствия описал сервер, чужой текст в кавычках, управляющие символы отклонены"

# 2. Кто и что подтвердить не может.
refused denied agent approve "$n" "$code"
refused denied ci approve "$n" "$code"
refused denied client approve "$n" 00000000
refused not-found client approve 99 "$code"
list ci
[[ $(field 'len(v["proposals"])') == 0 ]] || fail "ключ выкатки видит чужое предложение: $out"
list client
[[ $(field 'v["proposals"][0]["state"]') == waiting ]] || fail "отказ истратил предложение: $out"
for no in "key add $(cat "$keys/ci.pub")" "release key revoke" "secret set app KEY" "release set --live" "approve 1 $code" "status"; do
    refused denied agent propose "$no"
done
echo "ok   отказ: свой ключ, ключ без права, неверный код; ключи, секреты и выпуск предложить нельзя"

# 3. Подтверждение: один раз, итог виден агенту.
out=$(as client approve "$n" "$code") || fail "approve: $out"
refused already client approve "$n" "$code"
sleep 1
answers
[[ $pid != "$before" ]] || fail "restart не выполнен: $out"
list agent
[[ $(field 'v["proposals"][0]["state"]') == "done" ]] || fail "итог: $out"
echo "ok   подтверждение другим ключом выполняет команду один раз"

# 4. Сервер изменился — предложение недействительно.
propose noexec app
as client env set app A=1 >/dev/null || fail "env set"
refused stale client approve "$n" "$code"
grep -q noexec <<<"$(as client rules)" && fail "устаревшее предложение выполнено"
# Правка файла настроек без перезапуска — тоже другое состояние.
propose restart app
before=$pid
echo two >"$work/new.conf"
data=$work/new.conf as client config set app /app/app.conf --no-restart >/dev/null || fail "config set"
refused stale client approve "$n" "$code"
answers
[[ $pid == "$before" ]] || fail "предложение выполнено после правки файла настроек"
propose noexec app
as agent reject "$n" >/dev/null || fail "reject"
refused already client approve "$n" "$code"
echo "ok   изменившееся состояние и отозванное предложение — отказ"

# 5. Новый текст конфига: на сервере сейчас «two».
printf 'two\nthree \u202e\n' >"$work/new.conf"
data=$work/new.conf propose config set app /app/app.conf --why "add three"
grep -q "its changes are shown to a key that may read the file" <<<"$out" && ! grep -q "+three" <<<"$out" || fail "предложение конфига: $out"
[[ $(as client config get app /app/app.conf) == two ]] || fail "конфиг изменён без подтверждения"
out=$(as client proposals)
grep -qF '    +three \u{202e}' <<<"$out" && ! grep -q '^    [-+]two' <<<"$out" || fail "разница: $out"
grep -q "SHA256 $(sha256sum "$work/new.conf" | cut -d' ' -f1)" <<<"$out" || fail "сумма нового файла: $out"
list client
[[ $(field 'v["proposals"][-1]["diff"] == "@ line 2\n+three \\u{202e}\n"') == True ]] || fail "diff: $out"
list agent
[[ $(field 'v["proposals"][-1]["diff"]') == None ]] || fail "автор видит чужой файл: $out"
before=$pid
out=$(as client approve "$n" "$code") || fail "approve config set: $out"
as client config get app /app/app.conf | cmp - "$work/new.conf" || fail "конфиг не тот, что предложен"
for _ in {1..30}; do
    answers
    [[ $pid != "$before" ]] && break
    sleep 1
done
[[ $pid != "$before" ]] || fail "программа не перезапущена: $out"
echo broken >"$work/bad.conf"
data=$work/bad.conf propose config set app /app/app.conf
out=$(as client approve "$n" "$code") && fail "принят негодный конфиг: $out"
as client config get app /app/app.conf | cmp - "$work/new.conf" || fail "негодный конфиг поставлен"
list agent
[[ $(field 'v["proposals"][-1]["state"]') == failed ]] || fail "итог негодного конфига: $out"
data=$work/bad.conf refused denied agent config set app /app/app.conf
old=$n old_code=$code
data=$work/bad.conf propose config set app /app/app.conf --no-restart
data=/dev/null refused already client approve "$old" "$old_code"
as agent reject "$n" >/dev/null || fail "reject"
out=$(data=$work/bad.conf as agent propose config set app /app/none.conf) && fail "принят необъявленный файл: $out"
echo "ok   новый конфиг: человек видит разницу до решения, ставится ровно предложенный, негодный — нет"

# 6. Переполнение.
for i in 1 2 3 4; do propose ban "198.51.100.$i"; done
refused busy agent propose ban 198.51.100.5
echo "ok   у ключа не больше четырёх ожидающих предложений"

# Предел частоты: откатов у ограниченного ключа — 10 в час, отказ называет срок.
for _ in {1..10}; do refused no-release agent release cancel; done
refused rate-limited agent release cancel
out=$(as agent release cancel --json) && fail "предел частоты: $out"
python3 -I tools/console-schema.py error <<<"$out" || fail "предел частоты: $out"
[[ $(field '3000 < v["error"]["retry_after_s"] <= 3600 and v["error"]["retry"]') == True ]] || fail "предел частоты: $out"
refused no-release client release cancel
echo "ok   предел частоты: отказ со сроком, у администратора предела нет"

# Чтений — 120 в минуту; одним сеансом: вход на каждое не уложился бы в минуту.
for _ in {1..140}; do echo uptime; done >"$work/many"
many() { data=$work/many as "$1" || true; }
out=$(many agent)
grep -q "this key has used its 120 reads a minute" <<<"$out" || fail "чтения без предела: $(tail -n 3 <<<"$out")"
grep -q "reads a minute" <<<"$(many client)" && fail "предел чтений у администратора"
echo "ok   предел чтений: у ограниченного ключа есть, у администратора нет"

# 7. Перезагрузка по предложению; остальные не переживают её.
as agent reject "$n" >/dev/null || fail "reject"
propose reboot
out=$(as client approve "$n" "$code") || fail "approve reboot: $out"
wait $qemu 2>/dev/null || true
cp "$log" "$log.1"
start_server propose
answers
out=$(as client proposals) || fail "proposals"
grep -q "^no proposals since boot" <<<"$out" || fail "после перезагрузки: $out"
refused not-found client approve "$n" "$code"
python3 -I tools/audit-verify.py "@$secrets/audit/key" "$log.1" >"$work/audit" || fail "журнал: $(tail -3 "$work/audit")"
agent=$(ssh-keygen -lf "$keys/agent.pub" | awk '{print $2}')
client=$(ssh-keygen -lf "$keys/client.pub" | awk '{print $2}')
grep -aq "proposal.* 1 $agent proposes: restart app" "$log.1" && grep -aq "proposal.* 1 $client approves: restart app" "$log.1" ||
    fail "журнал без предложения: $(grep -a proposal "$log.1" | head -5)"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
no_panic "$log.1" "$log" || fail "ошибка в логе ядра"
echo "ok   перезагрузка снимает предложения, оба ключа — в журнале"
