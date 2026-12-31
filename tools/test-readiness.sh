#!/usr/bin/env bash
# Готовность отдельно от живости (kernel/src/readiness.rs, PLAN этап 18) в
# QEMU: app — два экземпляра, health = "/live", ready = "/ready" (общую
# базу изображает файл в /data: в нём — до какого времени она недоступна).
#   - один экземпляр не готов: запросы идут второму, ошибок нет;
#   - база недоступна минуту: ни одного перезапуска, быстрый 503 с
#     Retry-After, причина в ps и /.wsos/healthz; база вернулась — ответы
#     восстанавливаются сами, процессы те же;
#   - завис один процесс (не отвечает ни на один запрос, а запросы идут):
#     заменён только он, сосед всё это время отвечает;
#   - deploy --live выпуска, где /ready — 404: подмена отменена, работает
#     прежняя версия; исправный выпуск подменяется;
#   - deploy --live выпуска, который не отвечает на /live: подмена отменена,
#     здоровые прежние экземпляры не перезапущены;
#   - диск выпусков не принял отмену пробы: предупреждение в ответе и в
#     состоянии, запись повторяется сама;
#   - заголовок с новой пробой лёг на диск, а диск ответил ошибкой: выпуск не
#     принят, и проба с диска убирается сама;
#   - экземпляр перестал слушать порт, а процесс жив: заменён;
#   - замена зависшего не стала готова за срок: gw_instance_restart_failed,
#     запись в журнале, сосед отвечает.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip readiness: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
source tools/env.sh
export HOST_PORT=${HOST_PORT:-18780} WSOS_RESTART=1
source tools/qemu-server.sh

work=out/test-readiness
keys=$work/ssh
secrets=$work/secrets
rm -rf "$work"
mkdir -p "$keys" "$secrets/release" "$secrets/audit"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
python3 -c 'import secrets; print(secrets.token_hex(32))' >"$secrets/audit/key"
ssh-keygen -q -t ed25519 -N "" -C release -f "$work/release"
cp "$work/release.pub" "$secrets/release/ed25519.pub"
truncate -s 160M "$work/data.img"
truncate -s 400M "$work/releases.img"

app() { # app ВЕРСИЯ → каталог
    local d=$work/app-$1
    mkdir -p "$d"
    cat >"$d/ready.js" <<EOF
import { existsSync, readFileSync, writeFileSync } from "node:fs";
const VERSION = "$1";
const DB = "/data/db-down-until";
const dbDown = () => existsSync(DB) && Date.now() < Number(readFileSync(DB, "utf8"));
const port = Number(process.env.PORT);
let downUntil = 0;
let mute = VERSION === "hang";
// Запущенный после /sick-next готовым не станет.
const sick = existsSync("/data/sick-next");
const server = Bun.serve({
  port,
  async fetch(req) {
    const u = new URL(req.url);
    if (mute) await new Promise(() => {});
    const down = Date.now() < downUntil;
    if (u.pathname === "/down") {
      downUntil = Date.now() + Number(u.searchParams.get("ms"));
      return new Response("down " + process.pid);
    }
    if (u.pathname === "/db-down") {
      writeFileSync(DB, String(Date.now() + Number(u.searchParams.get("ms"))));
      return new Response("ok");
    }
    if (u.pathname === "/sick-next") {
      writeFileSync("/data/sick-next", "1");
      return new Response("ok");
    }
    if (u.pathname === "/live") {
      return new Response("alive");
    }
    if (u.pathname === "/ready" && VERSION !== "broken") {
      if (down || sick) return new Response("sick", { status: 503 });
      return dbDown() ? new Response("no database", { status: 503 }) : new Response("ready");
    }
    if (u.pathname === "/ready") return new Response("no such page", { status: 404 });
    if (u.pathname === "/mute") mute = true;
    if (u.pathname === "/deaf") { server.stop(); setInterval(() => {}, 1000); } // процесс остаётся
    return new Response(VERSION + " " + process.pid);
  },
});
console.log("app listening: " + VERSION);
EOF
    echo "$d"
}
cat >"$work/m.toml" <<'EOF'
volume = true
audit = true

[program.app]
command = ["/bin/bun", "/app/ready.js"]
profile = "bun"
port = 3000
instances = 2
health = "/live"
ready = "/ready"
EOF
{ read -r base; read -r layer; } < <(tools/rootfs-layers.sh "$rootfs" "$(app v1)")
python3 -I tools/nbd-faults.py $((HOST_PORT + 20)) "$work/releases.img" "$work/faults" >"$work/nbd.log" 2>&1 &
nbd=$!
for _ in {1..50}; do grep -q "nbd-faults: ready" "$work/nbd.log" && break; sleep .1; done
grep -q "nbd-faults: ready" "$work/nbd.log" || { echo "FAIL readiness: nbd-faults: $(tail -n1 "$work/nbd.log")"; exit 1; }
export ROOTFS=$layer BASE=$base SECRETS=$secrets MANIFEST=$work/m.toml MEMORY=2G CPU=max SMP=2 TIMEOUT=600 APP_PORT=3000 \
    DATA_DISK=$work/data.img RELEASE_DISK=nbd://127.0.0.1:$((HOST_PORT + 20))
trap 'rm -rf "$keys"; kill ${qemu:-} $nbd 2>/dev/null || true; wait ${qemu:-} 2>/dev/null || true' EXIT
app_url=http://127.0.0.1:$((HOST_PORT + 2))
console() {
    timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
deploy() {
    WSOS_SSH_KEY=$keys/client WSOS_SSH_PORT=$((HOST_PORT + 1)) WSOS_SSH_INSECURE=1 WSOS_RELEASE_KEY=$work/release \
        tools/wsos deploy wsos@127.0.0.1 --untested --manifest "$work/m.toml" --base "$base" --app "$(app "$1")" --live 2>&1
}
value() { console metrics | awk -v n="$1" '$1 == n { print $2 }'; }
get() { curl -sf --max-time 10 "$app_url$1"; }
code() { curl -s -o /dev/null --max-time 10 -w '%{http_code}' "$app_url$1" || true; }
pids() { for _ in {1..12}; do get / || echo none; echo; done | awk 'NF { print $NF }' | sort -u | tr '\n' ' '; }
# until СЕКУНД КОМАНДА... — ждать успеха команды
until_ok() {
    local end=$((SECONDS + $1))
    shift
    while ((SECONDS < end)); do
        "$@" && return 0
        sleep 1
    done
    return 1
}
both() {
    local now
    now=$(pids)
    [[ $(wc -w <<<"$now") == 2 && $now != *none* ]]
}
is() { [[ $(code "$2") == "$1" ]]; }

start_server readiness
trap 'rm -rf "$keys"; kill ${qemu:-} $nbd 2>/dev/null || true; wait ${qemu:-} 2>/dev/null || true' EXIT
until_ok 300 both || fail "нет двух экземпляров: $(pids)"
first=$(pids)
restarts=$(value user_restarts)
echo "ok   два экземпляра готовы: $first"

one=$(get '/down?ms=25000' | awk '{ print $2 }')
until_ok 25 eval '[[ $(value user_not_ready) == 1 ]]' || fail "экземпляр $one не выведен: $(console ps)"
for _ in {1..20}; do
    out=$(get /) || fail "ошибка, хотя второй экземпляр готов"
    [[ ${out#* } != "$one" ]] || fail "запрос пришёл не готовому экземпляру $one"
done
until_ok 60 both || fail "экземпляр не вернулся в выбор"
[[ $(pids) == "$first" ]] || fail "процессы сменились: $first → $(pids)"
echo "ok   один не готов: запросы у второго, потом оба снова в выборе"

get '/db-down?ms=60000' >/dev/null || fail "/db-down"
until_ok 30 is 503 / || fail "без базы ответ не 503"
head=$(curl -s -D - -o /dev/null --max-time 10 -w 'time %{time_total}\n' "$app_url/")
grep -qi '^retry-after: 5' <<<"$head" || fail "503 без Retry-After: $head"
awk '$1 == "time" && $2 > 1 { exit 1 }' <<<"$head" || fail "503 не быстрый: $head"
grep -q 'app:3000.*not ready: ready /ready: HTTP 503' <<<"$(console ps)" || fail "ps без причины: $(console ps)"
grep -q 'app: no instance is ready' <<<"$(console boot)" || fail "boot без причины: $(console boot)"
is 503 /.wsos/healthz || fail "/.wsos/healthz: $(code /.wsos/healthz)"
for _ in {1..7}; do
    sleep 5
    [[ $(value user_restarts) == "$restarts" ]] || fail "перезапуск без базы"
done
until_ok 60 is 200 / || fail "после возврата базы ответы не восстановились"
until_ok 30 both || fail "не оба экземпляра вернулись"
[[ $(pids) == "$first" && $(value user_restarts) == "$restarts" ]] || fail "процессы сменились: $first → $(pids)"
[[ $(value user_health_restarts) == 0 ]] || fail "user_health_restarts $(value user_health_restarts)"
echo "ok   база недоступна минуту: быстрый 503, ноль перезапусков, восстановилось само"

hung=$(get /mute | awk '{ print $2 }')
answered=0
for ((end = SECONDS + 90; SECONDS < end; )); do
    out=$(curl -sf --max-time 2 "$app_url/") && answered=$((answered + 1))
    [[ -z $out || ${out#* } != "$hung" ]] || fail "зависший $hung ответил"
    [[ $(value user_health_restarts) == 1 ]] && break
    sleep .5
done
[[ $(value user_health_restarts) == 1 ]] || fail "зависший не перезапущен"
((answered >= 5)) || fail "пока один завис, сосед ответил $answered раз"
until_ok 60 both || fail "замена не отвечает"
now=$(pids)
[[ " $now" != *" $hung "* ]] || fail "завис $hung, но он ещё отвечает: $now"
for p in $first; do
    [[ $p == "$hung" || " $now" == *" $p "* ]] || fail "перезапущен и исправный $p: $now"
done
echo "ok   завис $hung: заменён только он ($first→ $now), сосед ответил $answered раз"

out=$(deploy broken) && fail "выпуск с 404 на /ready подменён: $out"
grep -q 'not ready: app: ready /ready: HTTP 404' <<<"$out" || fail "причина отказа: $out"
[[ $(get /) == v1* && $(pids) == "$now" ]] || fail "после отказа: $(get /), $(pids)"
[[ $(value user_not_ready) == 0 ]] || fail "отклонённый выпуск остался в счёте: user_not_ready $(value user_not_ready)"
echo "ok   выпуск с 404 на пути готовности: подмена отменена, прежний работает"
health=$(value user_health_restarts)
swaps() { grep -ac 'swap: release .* as generation [0-9]*: .* files' "$log" || true; }
swaps_before=$(swaps)
deploy hang >"$work/hang.txt" &
hang=$!
until_ok 120 eval '(($(swaps) > swaps_before))' ||
    fail "подмена на зависший выпуск не началась: $(cat "$work/hang.txt")"
echo write >"$work/faults"
wait "$hang" && fail "зависший выпуск подменён: $(cat "$work/hang.txt")"
out=$(<"$work/hang.txt")
[[ $(pids) == "$now" ]] || fail "зависший выпуск стоил работающему экземпляров: $now → $(pids)"
[[ $(value user_health_restarts) == "$health" ]] || fail "зависший выпуск: user_health_restarts $health → $(value user_health_restarts)"
echo "ok   выпуск, который не отвечает: подмена отменена, прежние экземпляры не тронуты"
grep -q 'the release disk did not save the cancellation' <<<"$out" || fail "ответ молчит о диске: $out"
grep -q 'last change of the release disk' <<<"$(console status)" || fail "status молчит об отмене: $(console status)"
rm "$work/faults"
# По состоянию, а не по логу: на загруженной машине COM1 отстаёт на десятки секунд.
saved() { local s; s=$(console status) && ! grep -q 'last change of the release disk' <<<"$s"; }
until_ok 90 saved || fail "отмена не дописана: $(console status)"
echo "ok   диск выпусков не принял отмену: предупреждение, потом записано само"
trial_on_disk() { [[ $(od -An -tu1 -j17 -N1 "$work/releases.img" | tr -d ' ') != 255 ]]; }
echo trial >"$work/faults"
out=$(deploy v2) && fail "выпуск принят, хотя заголовок не записан: $out"
grep -q 'release disk: write error' <<<"$out" || fail "причина отказа: $out"
trial_on_disk || fail "проба на диск не попала: проверять нечего"
rm "$work/faults"
until_ok 90 saved || fail "прежний заголовок не дописан: $(console status)"
! trial_on_disk || fail "непринятый выпуск остался на диске пробным"
[[ $(pids) == "$now" ]] || fail "непринятый выпуск сменил процессы: $now → $(pids)"
echo "ok   заголовок с пробой лёг на диск, а команда не удалась: проба убрана сама"
# Заголовок диска выпусков пишется по 4 с: сервер в это время отвечает.
echo "slow 4" >"$work/faults"
waits=$(grep -c 'write 0 waits' "$work/nbd.log" || true)
deploy v2 >"$work/v2.txt" &
v2=$!
while kill -0 "$v2" 2>/dev/null; do
    curl -s -o /dev/null --max-time 10 -w '%{time_total}\n' "$app_url/live" >>"$work/slow.txt" || true
    sleep .1
done
wait "$v2" || fail "v2: $(cat "$work/v2.txt")"
rm "$work/faults"
waits=$(($(grep -c 'write 0 waits' "$work/nbd.log" || true) - waits))
((waits >= 2)) || fail "заголовок писался $waits раз: задержка не проверена"
worst=$(sort -n "$work/slow.txt" | tail -n1)
awk -v w="$worst" 'BEGIN { exit !(w < 3) }' || fail "пока диск выпусков пишет заголовок, сервер стоит: ответ через $worst с"
echo "ok   медленный диск выпусков: $waits записей заголовка по 4 с, худший ответ $worst с"
[[ $(get /) == v2* ]] || fail "после подмены: $(get / || true)"
echo "ok   исправный выпуск подменён"

until_ok 60 both || fail "после подмены не два экземпляра: $(pids)"
health=$(value user_health_restarts)
get /deaf >/dev/null || fail "/deaf"
until_ok 90 eval '[[ $(value user_health_restarts) -gt $health ]]' || fail "экземпляр не слушает порт, но не заменён: $(console ps)"
until_ok 60 both || fail "после замены глухого не два экземпляра: $(pids)"
echo "ok   экземпляр перестал слушать порт: заменён"
[[ $(value gw_instance_restart_failed) == 0 ]] || fail "gw_instance_restart_failed $(value gw_instance_restart_failed) до отказа"
restarted=$(value gw_instance_restarted)
get /sick-next >/dev/null || fail "/sick-next"
get /mute >/dev/null || fail "/mute"
for ((end = SECONDS + 240; SECONDS < end; )); do
    curl -sf --max-time 2 -o /dev/null "$app_url/" || true
    [[ $(value gw_instance_restart_failed) == 1 ]] && break
    sleep .5
done
[[ $(value gw_instance_restart_failed) == 1 ]] || fail "неудачный перезапуск не посчитан: $(console ps)"
[[ $(value gw_instance_restarted) == $((restarted + 1)) ]] || fail "gw_instance_restarted $(value gw_instance_restarted), было $restarted"
until_ok 30 grep -aq "restart-hung-failed app" "$log" || fail "неудачного перезапуска нет в журнале"
is 200 / || fail "сосед не отвечает"
echo "ok   замена зависшего не стала готова: посчитана и в журнале, сосед отвечает"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
true
