#!/usr/bin/env bash
# План задачи (approval/src/plan.rs, kernel/src/proposals.rs) в QEMU:
#   - негодный план, чужой сервер и чужое состояние отклоняются;
#   - шаги выполняются по порядку, проверки сверяют итог;
#   - сбой шага, упавшая программа и чужая команда останавливают план, отчёт
#     называет сделанное;
#   - перезагрузка — последним шагом, проверки — после неё.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip plan: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
source tools/env.sh
export HOST_PORT=${HOST_PORT:-19180} WSOS_RESTART=1
source tools/qemu-server.sh

work=out/test-plan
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
if (process.env.BROKEN) process.exit(3);
// Прежний экземпляр останавливается не сразу: всё это время он выглядит работающим.
process.on("SIGTERM", () => setTimeout(() => process.exit(0), 3000));
if (process.env.STUCK) setInterval(() => {}, 1000); // работает, но порт не слушает
else Bun.serve({ port: Number(process.env.PORT), fetch: () => new Response(`${process.pid} ${process.env.GREETING}`) });
EOF
cat >"$work/m.toml" <<'EOF'
volume = true
audit = true

[program.app]
command = ["/bin/bun", "/app/app.js"]
profile = "bun"
port = 3000

[program.other]
command = ["/bin/bun", "/app/app.js"]
profile = "bun"
port = 3001
start_timeout_s = 20
EOF
{ read -r base; read -r layer; } < <(tools/rootfs-layers.sh "$rootfs" "$work/app")
export ROOTFS=$layer BASE=$base SECRETS=$secrets MANIFEST=$work/m.toml MEMORY=2G CPU=max SMP=2 TIMEOUT=600 APP_PORT=3000 \
    DATA_DISK=$work/data.img
as() {
    local key=$1
    shift
    timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none -i "$keys/$key" wsos@127.0.0.1 "$@"
}
field() { python3 -I -c 'import json, sys; v = json.load(sys.stdin); print(eval(sys.argv[1]))' "$1" <<<"$out"; }
# refused КОД КЛЮЧ КОМАНДА...
refused() {
    local code=$1 key=$2
    shift 2
    out=$(as "$key" "$@" <"${input:-/dev/null}") && fail "$key: $*: выполнено: $out"
    grep -q "^code: $code" <<<"$out" || fail "$key: $*: нет кода $code: $out"
}
# plan СТРОКИ... — файл плана для нынешнего состояния сервера
plan() {
    out=$(as client status --json </dev/null) || fail "status: $out"
    { printf 'plan 1\ngoal проверка планов\nstate %s %s\n' "$(field 'v["boot_id"]')" "$(field 'v["revision"]')"
      printf '%s\n' "$@"; } >"$work/plan.txt"
}
propose() {
    plan "$@"
    out=$(as agent plan propose <"$work/plan.txt") || fail "plan propose: $out"
    n=$(sed -n 's/^proposal \([0-9]*\): waiting.*/\1/p' <<<"$out")
    code=$(sed -n 's/.*ssh HOST approve [0-9]* \([0-9a-f]*\)$/\1/p' <<<"$out")
    [[ -n $n && $code == "$(sha256sum "$work/plan.txt" | head -c 16)" ]] || fail "plan propose: $out"
}
# marks — состояния шагов и проверок плана $n
marks() {
    out=$(as "${1:-agent}" plan "$n" --json </dev/null) || fail "plan $n: $out"
    python3 -I tools/console-schema.py plan <<<"$out" || fail "plan $n: $out"
    marks="$(field 'v["state"] + " " + ",".join(s["state"] for s in v["steps"]) + " " + ",".join(s["state"] for s in v["checks"])')"
}
app=http://127.0.0.1:$((HOST_PORT + 2))
answers() {
    for _ in {1..60}; do
        pid=$(curl -sf --max-time 5 "$app/") && return 0
        sleep 1
    done
    fail "программа не отвечает"
}

start_server plan
answers
as client key add "role=agent $(cat "$keys/agent.pub")" </dev/null >/dev/null || fail "key add agent"
as client key add "role=deploy expires=never $(cat "$keys/ci.pub")" </dev/null >/dev/null || fail "key add ci"

# 1. Негодные планы: ничего не хранится.
bad() { # bad КОД СТРОКИ...
    local code=$1
    shift
    plan "$@"
    out=$(as agent plan propose <"$work/plan.txt") && fail "план принят: $*: $out"
    [[ $code == usage ]] || grep -q "^code: $code" <<<"$out" || fail "$*: нет кода $code: $out"
}
bad usage "step key add ssh-ed25519 AAAA"
bad usage "step reboot" "step restart app"
bad usage "step release live"
bad usage "step status"
bad usage "# step" "step restart app"
grep -q "line 4: unknown word" <<<"$out" || fail "номер строки: $out"
plan "step restart app"
sed -i 's/^state \(.*\) [0-9]*$/state \1 1/' "$work/plan.txt"
input=$work/plan.txt refused stale agent plan propose
sed -i 's/^state .*/state 00000000000000000000000000000000 1/' "$work/plan.txt"
input=$work/plan.txt refused stale agent plan propose
plan "step restart app" "check health ok"
out=$(as agent plan check <"$work/plan.txt") || fail "plan check: $out"
grep -q "restarts programs" <<<"$out" || fail "plan check без последствий: $out"
out=$(as client proposals </dev/null)
grep -q "^no proposals" <<<"$out" || fail "plan check сохранил план: $out"
echo "ok   негодный план отклонён с номером строки, чужое состояние — stale, plan check ничего не хранит"

# 2. План выполнен: настройка, перезапуск, проверки.
propose "step env set app GREETING=two  words" "step restart app" "check health ok" "check program app running"
refused denied agent approve "$n" "$code"
refused denied ci approve "$n" "$code"
refused denied client approve "$n" "$(echo "x$(cat "$work/plan.txt")" | sha256sum | head -c 16)"
out=$(as client approve "$n" "$code" </dev/null) || fail "approve: $out"
marks
[[ $marks == "done done,done done,done" ]] || fail "план: $marks: $out"
answers
[[ $pid == *" two  words" ]] || fail "настройка не действует: $pid"
refused already client approve "$n" "$code"
echo "ok   план: шаги по порядку, проверки итога, отчёт виден агенту"

# 3. Сбой шага: дальше не выполняется.
propose "step env set app GREETING=three" "step restart nosuch" "step env set app GREETING=four" "check health ok"
out=$(as client approve "$n" "$code" </dev/null) && fail "план со сбоем удался: $out"
marks
[[ $marks == "failed done,failed,skipped skipped" ]] || fail "сбой шага: $marks: $out"
grep -q three <<<"$(as client env </dev/null)" || fail "сделанное до сбоя пропало"
grep -q four <<<"$(as client env </dev/null)" && fail "шаг после сбоя выполнен"
echo "ok   сбой посередине: отчёт называет сделанное, остальное не выполнено"

# 4. Шаг сломал программу: следующий не начат.
propose "step env set app BROKEN=1" "step restart app" "step noexec app"
out=$(timeout 200 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
    -o IdentitiesOnly=yes -o IdentityAgent=none -i "$keys/client" wsos@127.0.0.1 approve "$n" "$code" </dev/null) && fail "сломанная программа: $out"
marks
[[ $marks == "failed done,done,skipped "* || $marks == "failed done,failed,skipped "* ]] || fail "сломанная программа: $marks: $out"
[[ $(field 'v["result"]') == *"after step 2: the restart failed"* ]] || fail "сломанная программа: $out"
grep -q BROKEN <<<"$(as client env </dev/null)" && fail "после неудачного перезапуска осталась новая настройка"
answers
echo "ok   программа не поднялась после шага — план остановлен"

# 4а. Перезапуск другой программы, начатый до плана, срывается во время его
# первого шага, и она возвращается к прежним значениям: новых проблем нет, и
# план за чужой перезапуск не отвечает.
as client env set other STUCK=1 </dev/null >/dev/null || fail "env set other"
as client restart other </dev/null >/dev/null || fail "restart other"
propose "step env set app GREETING=five" "step restart app" "check program app running"
grep -aq "WARNING: restart other:" "$log" && fail "чужой перезапуск сорвался раньше плана: проверка ничего не значит"
out=$(timeout 200 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
    -o IdentitiesOnly=yes -o IdentityAgent=none -i "$keys/client" wsos@127.0.0.1 approve "$n" "$code" </dev/null) || fail "план остановлен чужим перезапуском: $out"
marks
[[ $marks == "done done,done done" ]] || fail "план рядом с чужим перезапуском: $marks: $out"
log_has "WARNING: restart other:" || fail "чужой перезапуск не сорвался"
answers
[[ $pid == *" five" ]] || fail "настройка не действует: $pid"
echo "ok   неудачный перезапуск другой программы план не останавливает"

# 5. Чужая команда между шагами. Окно — ожидание запуска программы.
for _ in {1..5}; do
    propose "step restart app" "step restart app" "step restart app" "step restart app" "step noexec app"
    as client approve "$n" "$code" </dev/null >"$work/approve" 2>&1 &
    runner=$!
    sleep 1
    as client env set app OTHER=1 </dev/null >/dev/null || fail "env set"
    wait $runner && { as client rules reset </dev/null >/dev/null; continue; }
    break
done
marks
[[ $(field 'v["result"]') == "stale: someone else changed the server"* ]] || fail "чужая команда: $marks: $out"
[[ $marks == *skipped* ]] || fail "чужая команда: $marks"
answers
echo "ok   чужая команда между шагами останавливает план"

# 6. Перезагрузка в конце, проверки — после неё.
propose "step env set app GREETING=after" "step reboot" "check health ok" "check program app running"
out=$(as client approve "$n" "$code" </dev/null) || fail "approve: $out"
grep -q "the machine reboots" <<<"$out" || fail "approve: $out"
wait $qemu 2>/dev/null || true
cp "$log" "$log.1"
start_server plan
answers
[[ $pid == *" after" ]] || fail "настройка после перезагрузки: $pid"
for _ in {1..60}; do
    marks client
    [[ $marks == approved* ]] || break
    sleep 2
done
[[ $marks == "done done,done done,done" ]] || fail "проверки после перезагрузки: $marks: $out"

# 7. Проверка не сошлась; за второй перезагрузкой план уже не следит.
propose "step reboot" "check program nosuch running"
as client approve "$n" "$code" </dev/null >/dev/null || fail "approve"
wait $qemu 2>/dev/null || true
cp "$log" "$log.2"
start_server plan
answers
for _ in {1..30}; do
    marks client
    [[ $marks == *waiting ]] || break
    sleep 1
done
[[ $marks == "approved done failed" ]] || fail "проверка: $marks: $out"
as client reboot </dev/null >/dev/null || fail "reboot"
wait $qemu 2>/dev/null || true
start_server plan
answers
refused not-found client plan
python3 -I tools/audit-verify.py "@$secrets/audit/key" "$log.1" >/dev/null || fail "журнал"
grep -aq "proposal.* step 2: reboot" "$log.1" && grep -aq "proposal.* plan done" "$log.2" || fail "журнал без плана"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
no_panic "$log.1" "$log.2" "$log" || fail "ошибка в логе ядра"
echo "ok   перезагрузка в конце плана: проверки после неё, итог в отчёте и журнале"
