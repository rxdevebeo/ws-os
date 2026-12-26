#!/usr/bin/env bash
# wsos ui: путь страницы от пустого каталога до выкатки, запросами самой
# страницы (без браузера):
#   - чужие запросы отклоняются, ссылка действует один раз;
#   - мастер → wsos.toml → wsos dev в QEMU → ответ приложения;
#   - правка одного ключа сохраняет комментарии и доходит до машины;
#   - права сравниваются с сервером, выкатка без согласия на новые права
#     отклоняется, с согласием — проходит (сервер — вторая машина в QEMU с
#     прежним манифестом);
#   - остановка wsos ui останавливает и QEMU.
# Порты хоста — со сдвигом PORT_OFFSET (по умолчанию 25000), у сервера — ещё
# на 1000 больше.
set -euo pipefail
cd "$(dirname "$0")/.."
repo=$PWD
off=${PORT_OFFSET:-25000}
port=$((off + 700))
far=$((off + 1000))
top=${XDG_CACHE_HOME:-$HOME/.cache}/wsos/test-ui
work=$top/site
server=$top/server
log=$repo/out/test-ui.log
mkdir -p out
rm -rf "$top"
mkdir -p "$work"
keys=$work/.wsos/keys
WSOS_PORT_OFFSET=$off WSOS_SSH_PORT=$((22 + far)) WSOS_SSH_KEY=$keys/console_ed25519 \
    WSOS_KNOWN_HOSTS=$server/.wsos/run/known_hosts WSOS_RELEASE_KEY=$keys/release_ed25519 \
    "$repo/tools/wsos" ui "$work" --port "$port" >"$log" 2>&1 &
ui=$!
machine=
trap 'kill $ui $machine 2>/dev/null || true' EXIT

url=http://127.0.0.1:$port
session=
get() { curl -s --max-time 20 -H "X-Wsos-Session: $session" "$url$1"; }
post() {
    curl -s --max-time 60 -H "X-Wsos-Session: $session" -H "Origin: $url" \
        -H 'Content-Type: application/json' --data-binary "$2" "$url$1"
}
# Значение ответа: выражение Python от a.
of() { python3 -I -c 'import json,sys; a=json.load(sys.stdin); print(eval(sys.argv[1]))' "$1"; }
# Вывод команды из места $1 (0 — эта машина, 1 — сервер).
output() { get /api/state | of "(a['tasks'][$1] or {}).get('log', '')"; }
fail() {
    echo "FAIL ui: $*, лог: $log"
    tail -5 "$log"
    for slot in 0 1; do output "$slot" 2>/dev/null | tail -15; done
    exit 1
}
# Ждать, пока $2… не выполнится, не дольше $1 с.
wait_for() {
    local end=$((SECONDS + $1))
    shift
    until "$@"; do
        ((SECONDS < end)) || return 1
        kill -0 $ui 2>/dev/null || return 1
        sleep 1
    done
}
idle() { [[ $(get /api/state | of "a['tasks'][$1]['running']") == False ]]; }
code() { get /api/state | of "a['tasks'][$1]['code']"; }
dev_up() {
    idle 0 && fail "wsos dev завершилась"
    grep -q "open http://127.0.0.1:$((3000 + off))/" <<<"$(output 0)"
}
answers() { [[ $(curl -s --max-time 5 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$((3000 + $1))/") == 200 ]]; }
no_qemu() { ! pgrep -f "hostfwd=tcp:127.0.0.1:$((22 + off))-" >/dev/null; }

wait_for 300 grep -q "^open " "$log" || fail "нет ссылки"
start=$SECONDS
token=$(sed -n 's/^open .*#//p' "$log")
status() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
[[ $(status -H 'Host: evil.example' "$url/") == 403 ]] || fail "чужой Host принят"
[[ $(status -H 'Origin: http://127.0.0.1:1' "$url/") == 403 ]] || fail "чужой Origin принят"
[[ $(status "$url/api/project") == 401 ]] || fail "без сеанса — не 401"
session=$(post /api/login "{\"token\":\"$token\"}" | of "a['session']")
[[ $(status -H "Origin: $url" -H 'Content-Type: application/json' -d "{\"token\":\"$token\"}" "$url/api/login") == 401 ]] ||
    fail "ссылка сработала второй раз"
echo "ok   ui: чужие запросы отклонены, ссылка — на один раз"

grep -q 'created wsos.toml' <<<"$(post /api/init '{"scenario":"bun"}')" || fail "мастер"
grep -q '^{}' <<<"$(post /api/run '{"what":"dev"}')" || fail "запуск wsos dev"
wait_for "${BOOT_LIMIT:-900}" dev_up || fail "машина не поднялась"
wait_for 60 answers "$off" || fail "приложение не ответило"
echo "ok   ui: мастер, wsos dev, ответ — $((SECONDS - start)) с"

# Сервер появится позже — с манифестом до правки.
mkdir -p "$server/.wsos"
cp "$work/wsos.toml" "$work/server.js" "$server/"
cp -r "$work/.wsos/keys" "$server/.wsos/"

get /api/project >"$top/project.json"
python3 -I - "$top/project.json" >"$top/change.json" <<'PY'
import json, sys
p = json.load(open(sys.argv[1]))
change = {"op": "set", "section": "program.app", "key": "outbound", "value": ["dns", "api.example.com:443"]}
print(json.dumps({"text": p["text"], "change": change}))
PY
post /api/edit "@$top/change.json" >"$top/edit.json"
[[ $(of "a['error'] is None and any(c.startswith('+ outbound') for c in a['changes'])" <"$top/edit.json") == True ]] ||
    fail "новое право не показано"
python3 -I - "$top/edit.json" "$top/project.json" >"$top/save.json" <<'PY'
import json, sys
e, p = (json.load(open(f)) for f in sys.argv[1:])
print(json.dumps({"text": e["text"], "revision": p["revision"]}))
PY
grep -q revision <<<"$(post /api/save "@$top/save.json")" || fail "сохранение"
diff <(grep -v '^outbound' "$work/wsos.toml") "$server/wsos.toml" >/dev/null || fail "изменилось не только outbound"
[[ $(post /api/save "@$top/save.json" | of "a.get('error', '')") == *"changed outside"* ]] ||
    fail "старая версия перезаписала файл"
redeployed() { grep -q "redeployed live with the new manifest" <<<"$(output 0)"; }
wait_for 180 redeployed || fail "правка не дошла до машины"
wait_for 60 answers "$off" || fail "нет ответа после правки"
echo "ok   ui: правка сохранила остальной текст и дошла до машины"
post /api/stop '{"slot":0}' >/dev/null
wait_for 30 idle 0 || fail "wsos dev не остановилась"
wait_for 20 no_qemu || fail "QEMU осталась после Stop"
echo "ok   ui: Stop остановила wsos dev и QEMU"

(cd "$server" && exec "$repo/tools/wsos" dev --manifest wsos.toml --no-watch --port-offset "$far") >"$log.server" 2>&1 &
machine=$!
server_up() { grep -q "machine is up" "$log.server"; }
wait_for 300 server_up || fail "сервер не поднялся: $log.server"
wait_for 60 answers "$far" || fail "сервер не ответил"
run() { # команда, ещё поля; ждёт конца
    grep -q '^{}' <<<"$(post /api/run "{\"what\":\"$1\",\"host\":\"wsos@127.0.0.1\"${2:-}}")" || fail "$1 не запустилась"
    wait_for 300 idle 1 || fail "$1 не закончилась"
}
run rights
[[ $(code 1) == 0 ]] && grep -q "+ outbound app: api.example.com:443" <<<"$(output 1)" || fail "rights"
deploy=",\"live\":true,\"check\":\"http://127.0.0.1:$((3000 + far))/\""
run deploy "$deploy"
[[ $(code 1) != 0 ]] && grep -q -- "--same-rights" <<<"$(output 1)" || fail "новые права выкачены без согласия"
run deploy "$deploy,\"accept_rights\":true"
[[ $(code 1) == 0 ]] || fail "выкатка: код $(code 1)"
run rights
grep -q "rights: the same" <<<"$(output 1)" || fail "на сервере не тот манифест"
wait_for 30 answers "$far" || fail "сервер не ответил после выкатки"
echo "ok   ui: права показаны, выкатка — только с согласия"
kill $machine
wait $machine 2>/dev/null || true
machine=

grep -q '^{}' <<<"$(post /api/run '{"what":"dev"}')" || fail "запуск wsos dev снова"
has_qemu() { ! no_qemu; }
wait_for 120 has_qemu || fail "QEMU не запустилась"
kill $ui
for _ in {1..20}; do no_qemu && break; sleep 1; done
no_qemu || { echo "FAIL ui: QEMU пережила wsos ui"; exit 1; }
rm -rf "$top"
echo "ok   ui: вместе со страницей остановилась и QEMU ($((SECONDS - start)) с)"
