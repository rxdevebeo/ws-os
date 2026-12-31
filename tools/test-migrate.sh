#!/usr/bin/env bash
# Снимок тома перед миграцией и откат данных (О9,
# kernel/src/migrate.rs) в QEMU: Bun за входной точкой,
# instances = 2, том /data, задание before пишет схему в /data/schema.
# Версия приложения отвечает 500, если схема не её: так видно, что старый
# код на новой схеме не работает.
#   - совместимая подмена на ходу: снимок migrate-<SHA> перед заданием,
#     подтверждение выпуска его удаляет;
#   - задание ничего не записало: снимка нет, выкатка так и говорит;
#   - задание, начатое поколением до прежнего, монопольная подмена
#     останавливает до снимка;
#   - ломающая миграция без флага: старые отвечают 500 недолго, затем запросы
#     ждут новых; вывод задания — в выводе выкатки;
#   - программа мигрирует сама при запуске: экземпляры стартуют по одному;
#   - монопольная подмена (--exclusive), задание падает посреди миграции:
#     под нагрузкой ни одной ошибки, схема — как до выпуска, работает
#     прежний;
#   - монопольная подмена, задание прошло: под нагрузкой ни одной ошибки
#     (старые остановлены до миграции, запросы ждали);
#   - release rollback этой пробы без --data — отказ; --data без имени —
#     что потеряется; с именем снимка — код и данные назад без перезагрузки;
#   - совместимая подмена с падающим заданием: подсказка volume restore, и
#     она возвращает схему;
#   - пробная загрузка выпуска с mode = "exclusive" и data_format 2:
#     повторная загрузка снимок не переснимает; release cancel — данные и
#     data_format к снимку, после перезагрузки прежний выпуск (data_format
#     1) запускается;
#   - монопольная подмена, выпуск отвечает 500: доля ошибок выше порога, но
#     не откат (он вернул бы том к снимку), а удержание пробы; решает
#     владелец (аудит 2026-12-17, P2-H1);
#   - пробная загрузка с монопольной миграцией не подтверждена за две
#     загрузки (QEMU убит): прежний слот, том до программ — к снимку
#     миграции (P2-M1);
#   - отменённая проба до перезагрузки границ версий на томе не поднимает:
#     действующий выпуск после неё запускается;
#   - монопольная миграция без снимка (все места заняты) не начинается, а
#     с освободившимся местом идёт сама;
#   - данные брошенной пробы не возвращаются: прежний выпуск не запускается,
#     пока возврат не удался (фича migrate-fault-test);
#   - снимок подтверждённого выпуска не удалился: проба следующего его
#     удаляет, а не возвращает к нему данные;
#   - то же при подмене на ходу: возврат не удался — прежний выпуск ждёт
#     перезагрузки;
#   - программы не вышли за срок: данные под ними не заменяются;
#   - подтверждённый выпуск, чей слот испорчен: данные не возвращаются, решает
#     владелец;
#   - release cancel, который не вернул данные, говорит об остановленных
#     программах, а без снимка отказывает до их остановки.
#   - программа с replace = "stop-first", оставленная от позапрошлого
#     поколения, после SIGKILL ещё выходит: ни монопольная миграция, ни замена
#     рядом с ней не начинаются, прежний выпуск работает снова.
#   - /data больше половины памяти файлов: снимок читается на место нынешних
#     файлов, а не рядом с ними; содержимое то же и после перезагрузки.
#   - задание пишет и в /db: базы возвращаются вместе с /data — после упавшей
#     миграции, по rollback --data, по отмене пробной загрузки и если питание
#     пропало между двумя дисками; подтверждение снимок /db удаляет.
#   - задание изменило данные вызовом, который не удался или оборван выходом
#     (userland/c/partial-change.c): снимок остаётся, откат возвращает данные.
# ONLY=main, ONLY=exit, ONLY=safety, ONLY=large, ONLY=db, ONLY=partial — одна часть (и образ): части идут рядом
# в разных копиях. Без ONLY — все подряд, каждая на чистых дисках: safety
# кончается испорченным выпуском, а db, partial и large ждут схему 1.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ -z ${ONLY:-} ]]; then
    for part in main exit safety db partial large; do
        ONLY=$part bash tools/test-migrate.sh || { echo "FAIL migrate: часть $part"; exit 1; }
    done
    exit 0
fi
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip migrate: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
source tools/env.sh
source tools/qemu-server.sh

work=out/test-migrate
keys=$work/ssh
secrets=$work/secrets
rm -rf "$work" out/test-migrate.log.boot*
mkdir -p "$keys" "$secrets/release" "$secrets/audit"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
python3 -c 'import secrets; print(secrets.token_hex(32))' >"$secrets/audit/key"
ssh-keygen -q -t ed25519 -N "" -C release -f "$work/release"
cp "$work/release.pub" "$secrets/release/ed25519.pub"
truncate -s 1G "$work/data.img"
truncate -s 400M "$work/releases.img"
db=
if [[ $ONLY == db || $ONLY == partial ]]; then
    db='db = true'
    truncate -s 256M "$work/db.img"
    export DB_DISK=$work/db.img
fi
if [[ $ONLY == partial ]]; then
    gcc -Wall -Wextra -Werror -O2 -static -pthread userland/c/partial-change.c -o "$work/partial-change"
fi

# app ВЕРСИЯ СХЕМА МИГРАЦИЯ → каталог. Миграция: ok — записать схему;
# fail — записать «half» и упасть; none — только прочитать; big — как fail, но
# сначала испортить большой файл.
app() {
    local d=$work/app-$1
    mkdir -p "$d"
    [[ ! -e $work/partial-change ]] || cp "$work/partial-change" "$d/"
    cat >"$d/live.js" <<EOF
import { closeSync, existsSync, fsyncSync, openSync, readFileSync, readSync, readdirSync, rmSync, statSync, writeFileSync, writeSync } from "fs";
const VERSION = "$1", SCHEMA = "$2";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const schema = () => { try { return readFileSync("/data/schema", "utf8"); } catch { return "none"; } };
// Миграция при запуске: два экземпляра разом — гонка.
if (existsSync("/data/lock")) writeFileSync("/data/race", VERSION);
writeFileSync("/data/lock", VERSION);
await sleep(1000);
rmSync("/data/lock", { force: true });
Bun.serve({
  port: Number(process.env.PORT ?? 3000),
  async fetch(req) {
    const u = new URL(req.url);
    if (u.pathname === "/race") return new Response(existsSync("/data/race") ? "race" : "one by one");
    if (u.pathname === "/schema") return new Response(schema());
    if (u.pathname === "/fill") {
      // 320 МиБ: рядом со второй копией в 512 МиБ не помещаются.
      const f = openSync("/data/fill", "w"), part = new Uint8Array(1 << 20);
      for (let i = 0; i < 320; i++) { part.fill(i % 251 + 1); writeSync(f, part); await sleep(0); }
      closeSync(f);
      // Почти одни дыры: память они занять не должны и после возврата.
      const s = openSync("/data/holes", "w");
      writeSync(s, "end", 400 << 20);
      closeSync(s);
      return new Response("filled");
    }
    if (u.pathname === "/sum") {
      const f = openSync("/data/fill", "r"), part = new Uint8Array(1 << 20);
      let sum = 0n, n;
      while ((n = readSync(f, part)) > 0) { sum = Bun.hash(part.subarray(0, n), sum); await sleep(0); }
      closeSync(f);
      return new Response(sum + " " + statSync("/data/holes").size + " " + existsSync("/data/fresh"));
    }
    if (u.pathname === "/dbfill") {
      // Страницы разные: возврат к чужим был бы виден в сумме.
      const f = openSync("/db/base", "w"), part = new Uint8Array(1 << 20);
      for (let i = 0; i < 24; i++) { crypto.getRandomValues(part.subarray(0, 65536)); part.fill(i + 1, 65536); writeSync(f, part, 0, part.length, i << 20); }
      fsyncSync(f);
      closeSync(f);
      return new Response("filled");
    }
    if (u.pathname === "/dbbulk") {
      const f = openSync("/db/bulk", "w"), part = new Uint8Array(1 << 20).fill(9);
      for (let i = 0; i < 200; i++) { writeSync(f, part, 0, part.length); if (i % 8 === 7) fsyncSync(f); }
      fsyncSync(f);
      closeSync(f);
      return new Response("filled");
    }
    if (u.pathname === "/dbflood") {
      // До отказа; ответ — сколько МиБ вошло.
      rmSync("/db/bulk", { force: true });
      const f = openSync("/db/flood", "w"), part = new Uint8Array(1 << 20).fill(7);
      let n = 0;
      try { for (; n < 512; n++) { writeSync(f, part, 0, part.length); if (n % 8 === 7) fsyncSync(f); } } catch (e) { if (e.code !== "ENOSPC") throw e; }
      closeSync(f);
      rmSync("/db/flood");
      return new Response(String(n));
    }
    if (u.pathname === "/dbsum") {
      return new Response(Bun.hash(readFileSync("/db/base")) + " " + readdirSync("/db").sort().join(","));
    }
    if (schema() !== SCHEMA) return new Response(VERSION + " on schema " + schema(), { status: 500 });
    if (VERSION.startsWith("bad")) return new Response(VERSION, { status: 500 });
    if (u.pathname === "/work") {
      await sleep(Number(u.searchParams.get("ms") ?? 1000));
      return new Response(VERSION + " work");
    }
    return new Response(VERSION);
  },
});
EOF
    cat >"$d/migrate.js" <<EOF
import { appendFileSync, closeSync, existsSync, fsyncSync, openSync, readFileSync, renameSync, writeFileSync, writeSync } from "fs";
if ("$3" === "none") { console.log("schema", readFileSync("/data/schema", "utf8"), "is up to date"); process.exit(0); }
console.log("migrating to schema $2");
if ("$3" === "big") {
  const f = openSync("/data/fill", "r+");
  writeSync(f, "damaged by the migration");
  closeSync(f);
  appendFileSync("/data/fill", "tail");
  writeFileSync("/data/fresh", "new");
}
// Задания первой версии идут и при каждой загрузке: базу она не меняет.
if ("$1" !== "v1" && existsSync("/db/base")) {
  // Как миграция базы: страницы вразброс, новый файл, прежний под другим именем.
  const f = openSync("/db/base", "r+"), page = new Uint8Array(4096).fill(0xee);
  for (let i = 0; i < 2000; i++) writeSync(f, page, 0, 4096, (i * 7919 % 6144) * 4096);
  fsyncSync(f);
  closeSync(f);
  writeFileSync("/db/fresh", "schema $2");
  renameSync("/db/base", "/db/moved");
  writeFileSync("/db/base", "schema $2");
}
if ("$3" === "fail" || "$3" === "big") { writeFileSync("/data/schema", "half"); console.log("migration failed"); process.exit(3); }
await new Promise((r) => setTimeout(r, 2000));
writeFileSync("/data/schema", "$2");
EOF
    cat >"$d/long.js" <<EOF
import { writeFileSync } from "fs";
console.log("long job writes");
for (let i = 0; ; i++) { writeFileSync("/data/long", String(i)); await new Promise((r) => setTimeout(r, 200)); }
EOF
    echo "$d"
}
manifest() { # manifest ФАЙЛ DATA_FORMAT [ЛИШНЕЕ У ЗАДАНИЯ]
    cat >"$1" <<EOF
volume = true
audit = true
data_format = $2
gateway_rate_per_ip = 1000000
gateway_burst_per_ip = 2000000
gateway_conns_per_ip = 64

[program.app]
command = ["/bin/bun", "/app/live.js"]
profile = "bun"
port = 3000
instances = 2
stop_timeout_s = 15
$db

[job.long]
command = ["/bin/bun", "/app/long.js"]
profile = "bun"
console = true
timeout_s = 3600

[job.migrate]
command = ["/bin/bun", "/app/migrate.js"]
profile = "bun"
before = "app"
$db
${3:-}
EOF
}
manifest "$work/m.toml" 1
manifest "$work/mx.toml" 2 'mode = "exclusive"'
{ read -r base; read -r layer; } < <(tools/rootfs-layers.sh "$rootfs" "$(app v1 1 ok)")

export ROOTFS=$layer BASE=$base SECRETS=$secrets MANIFEST=$work/m.toml MEMORY=2G CPU=max SMP=2 \
    FEATURES=migrate-fault-test APP_PORT=3000 \
    DATA_DISK=$work/data.img RELEASE_DISK=$work/releases.img
trap 'rm -rf "$keys"; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
app_url=http://127.0.0.1:$((HOST_PORT + 2))
ssh_opts=(-F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
    -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client")
console() { timeout 300 ssh "${ssh_opts[@]}" wsos@127.0.0.1 "$@"; }
slow=1
[[ ${WSOS_QEMU_ACCEL:-auto} != tcg && -w /dev/kvm ]] || slow=8
slow_get() { curl --silent --fail --max-time $((120 * slow)) "$app_url$1"; }
# Без KVM программы поднимаются дольше: запросы ждут их дольше 30 с.
export WSOS_GATEWAY_DRAIN_HOLD_MS=$((30000 * slow)) LOAD_TIMEOUT_S=$((60 * slow)) TIMEOUT=$((900 * slow))
deploy() { # deploy ВЕРСИЯ СХЕМА МИГРАЦИЯ [ключи wsos deploy]
    local v=$1 s=$2 mig=$3
    shift 3
    WSOS_SSH_KEY=$keys/client WSOS_SSH_PORT=$((HOST_PORT + 1)) WSOS_SSH_INSECURE=1 WSOS_RELEASE_KEY=$work/release \
        tools/wsos deploy wsos@127.0.0.1 --untested --manifest "${MANIFEST_V:-$work/m.toml}" --base "$base" --app "$(app "$v" "$s" "$mig")" "$@" 2>&1
}
get() { curl --silent --fail --max-time 10 "$app_url$1"; }
up() {
    for ((i = 0; i < 120 * slow; i++)); do
        get / >/dev/null && return 0
        sleep 1
    done
    return 1
}
boot_only() { # загрузить и не ждать ответа программы
    if [[ -n ${qemu:-} ]]; then
        kill $qemu 2>/dev/null || true
        wait $qemu 2>/dev/null || true
        cp "$log" "$log.boot$n"
    fi
    n=$((${n:-0} + 1))
    start_server migrate
}
boot() {
    boot_only
    up
}
# Перезагрузка: QEMU в тестах выходит при сбросе машины — дождаться выхода
# и загрузить снова с теми же дисками.
reboot_wait() { # reboot_wait [КОМАНДА КОНСОЛИ...]
    leave "${@:-reboot}"
    boot
}
leave() { # leave КОМАНДА КОНСОЛИ...
    console "$@" </dev/null >/dev/null || true
    for ((i = 0; i < 60 * slow; i++)); do
        kill -0 $qemu 2>/dev/null || break
        sleep 1
    done
}

# Нагрузка во время команды: 8 потоков коротких запросов и 4 медленных
# (/work 3 с), начатых до команды. Печатает коды и версии ответов.
under_load() { # under_load КОМАНДА...
    python3 -I - "$app_url" "$@" <<'EOF'
import collections, os, subprocess, sys, threading, time, urllib.request, urllib.error
app, cmd = sys.argv[1], sys.argv[2:]
codes, versions, slow = collections.Counter(), collections.Counter(), collections.Counter()
stop = threading.Event()
def get(path):
    try:
        with urllib.request.urlopen(app + path, timeout=float(os.environ["LOAD_TIMEOUT_S"])) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
    except Exception as e:
        return type(e).__name__, ""
def short():
    while not stop.is_set():
        code, body = get("/")
        codes[code] += 1
        versions[body] += 1
def slow_one(n):
    code, body = get(f"/work?ms=3000&n={n}")
    slow[f"{code} {body}"] += 1
threads = [threading.Thread(target=short) for _ in range(8)]
for t in threads: t.start()
time.sleep(1)
slows = [threading.Thread(target=slow_one, args=(n,)) for n in range(4)]
for t in slows: t.start()
time.sleep(0.3)
started = time.time()
out = subprocess.run(cmd, capture_output=True, text=True, stdin=subprocess.DEVNULL)
took = time.time() - started
time.sleep(1)
stop.set()
for t in threads + slows: t.join()
print(out.stdout + out.stderr)
print(f"RESULT rc {out.returncode} took {took:.1f} s short {dict(codes)} versions {dict(versions)} slow {dict(slow)}")
EOF
}
snapshots() { console volume snapshots </dev/null; }

boot || fail "v1 не поднялся"
[[ $(get /) == v1 && $(get /schema) == 1 ]] || fail "v1: $(get / || true) $(get /schema || true)"
[[ $(get /race) == "one by one" ]] || fail "экземпляры образа мигрировали разом"
echo "ok   образ: v1, схема 1, экземпляры стартовали по одному"

cur=v1
part() { [[ $ONLY == "$1" ]]; }
if part main; then
# --- Совместимая подмена: снимок перед миграцией, подтверждение его удаляет.
out=$(deploy v2 1 ok --live) || fail "v2: $out"
v2_out=$out
[[ $(get /) == v2 ]] || fail "v2 не отвечает: $(get / || true)"
grep -q "^migrate-" <<<"$(snapshots)" || fail "нет снимка перед миграцией: $(snapshots)"
grep -q "migration snapshot migrate-.* (compatible mode)" <<<"$(console release </dev/null)" ||
    fail "release не показывает снимок миграции: $(console release </dev/null)"
out=$(console release confirm </dev/null) || fail "release confirm: $out"
wait_log "migrate: snapshot migrate-.* dropped: the release is confirmed" $((30 * slow)) || fail "снимок не удалён подтверждением"
grep -q "^migrate-" <<<"$(snapshots)" && fail "снимок остался после подтверждения: $(snapshots)"
[[ $(get /race) == "one by one" ]] || fail "новые экземпляры мигрировали разом"
grep -q "^job migrate| migrating to schema 1$" <<<"$v2_out" || fail "в выводе выкатки нет строк задания: $v2_out"
echo "ok   совместимая подмена: снимок перед заданием, удалён подтверждением; вывод задания — в выводе выкатки"

# --- Нечего применять: снимок не держится.
out=$(deploy v2 1 none --live) || fail "v2 none: $out"
grep -q "the migration changed nothing in /data" <<<"$out" || fail "пустая миграция: $out"
grep -q "^job migrate| schema 1 is up to date$" <<<"$out" || fail "пустая миграция: вывод: $out"
grep -q "^migrate-" <<<"$(snapshots)" && fail "пустая миграция: снимок остался: $(snapshots)"
console release confirm </dev/null >/dev/null || fail "release confirm"
echo "ok   задание ничего не записало: снимка нет"

# --- Задание, которое подмена оставила дорабатывать, пишет в тот же том.
console run long </dev/null >"$work/long.out" 2>&1 &
wait_log "long job writes" $((60 * slow)) || fail "задание long не запустилось: $(cat "$work/long.out")"
out=$(deploy v2 1 none --live) || fail "v2 при задании: $out"
console release confirm </dev/null >/dev/null || fail "release confirm при задании"
log_lacks "job long: exited" || fail "обычная подмена остановила задание"
out=$(deploy v2 1 ok --live --exclusive) || fail "монопольная при задании: $out"
log_settled
python3 -I - "$log" <<'EOF' || fail "задание прежнего поколения не остановлено до миграции"
import sys
lines = open(sys.argv[1], errors="replace").read().splitlines()
at = lambda what: max((i for i, l in enumerate(lines) if what in l), default=-1)
long, migrate = at("job long: exited"), at("job migrate: /bin/bun")
print(long, migrate)
sys.exit(not 0 <= long < migrate)
EOF
console release confirm </dev/null >/dev/null || fail "release confirm после монопольной"
echo "ok   монопольная подмена останавливает и задание, начатое поколением до прежнего"

export work keys base HOST_PORT
export -f deploy app
out=$(under_load bash -c 'deploy v8 8 ok --live')
grep -q "answered with errors during the migration: requests waited [0-9]* ms" <<<"$out" || fail "ломающая без флага: $out"
res=$(grep '^RESULT' <<<"$out")
grep -q "'v8'" <<<"$res" || fail "ломающая без флага: v8 не отвечала: $res"
read -r good bad < <(python3 -I -c 'import ast,re,sys
c=ast.literal_eval(re.search(r"short (\{.*?\})", sys.argv[1])[1]); print(c.get(200,0), sum(c.values())-c.get(200,0))' "$res")
((bad < good)) || fail "ломающая без флага: ошибок $bad, ответов $good: $res"
log_has "the migration breaks the running release, requests wait" || fail "ломающая без флага: нет строки в логе"
snap=$(grep -o '^migrate-[0-9a-f]*' <<<"$(snapshots)")
out=$(console release rollback --data "$snap" </dev/null) || fail "ломающая без флага, rollback --data: $out"
[[ $(get /schema) == 1 && $(get /) == v2 ]] || fail "ломающая без флага, после отката: $(get /schema || true) $(get / || true)"
echo "ok   ломающая миграция без флага: ошибок $bad из $((good + bad)), дальше запросы ждали: ${res#RESULT }"

# --- Монопольная, задание падает посреди миграции.
out=$(under_load bash -c 'deploy v3 2 fail --live --exclusive')
grep -q "/data is back to the snapshot before the migration; the running release serves again" <<<"$out" ||
    fail "exclusive fail: $out"
res=$(grep '^RESULT' <<<"$out")
grep -Eq "short \{200: [0-9]+\}" <<<"$res" || fail "exclusive fail: не все ответы 200: $res"
grep -q "slow {'200 v2 work': 4}" <<<"$res" || fail "exclusive fail: начатые запросы не дошли: $res"
[[ $(get /schema) == 1 && $(get /) == v2 ]] || fail "после неудачи: схема $(get /schema || true), ответ $(get / || true)"
grep -q "trial" <<<"$(console release </dev/null)" && fail "неудачный выпуск остался на пробе"
echo "ok   монопольная, задание упало: схема 1, работает v2: ${res#RESULT }"

# --- Монопольная, задание прошло: старые не видят новой схемы.
out=$(under_load bash -c 'deploy v3 2 ok --live --exclusive')
grep -q "is live after an exclusive migration" <<<"$out" || fail "exclusive: $out"
res=$(grep '^RESULT' <<<"$out")
grep -Eq "short \{200: [0-9]+\}" <<<"$res" || fail "exclusive: не все ответы 200: $res"
grep -q "slow {'200 v2 work': 4}" <<<"$res" || fail "exclusive: начатые запросы не дошли: $res"
grep -q "'v3'" <<<"$res" || fail "exclusive: v3 не отвечала под нагрузкой: $res"
[[ $(get /schema) == 2 && $(get /) == v3 ]] || fail "после монопольной: схема $(get /schema || true), ответ $(get / || true)"
# Запросы ждут остановку старых, миграцию (2 с) и запуск новых — не срок
# остановки целиком (stop_timeout_s = 15): старые выходят, дождавшись начатых.
held=$(grep -o 'requests held [0-9]* ms' <<<"$out" | awk '{print $3}')
((slow > 1 || held < 15000)) || fail "запросы ждали $held мс: остановка старых шла до stop_timeout_s"
echo "ok   монопольная подмена под нагрузкой, запросы ждали $held мс: ${res#RESULT }"

# --- Откат пробы с монопольной миграцией.
out=$(console release rollback </dev/null) && fail "rollback без --data принят: $out"
grep -q "exclusive mode: the previous code does not run on the new schema" <<<"$out" || fail "rollback: $out"
out=$(console release rollback --data </dev/null) || fail "rollback --data: $out"
grep -q "writes to /data\( and /db\)\? after .* UTC (.* volume commits) are lost" <<<"$out" || fail "rollback --data: $out"
snap=$(grep -o 'confirm: release rollback --data migrate-[0-9a-f]*' <<<"$out" | awk '{print $NF}')
[[ -n $snap ]] || fail "rollback --data: нет имени снимка: $out"
out=$(console release rollback --data migrate-000000000000 </dev/null) && fail "чужое имя снимка принято: $out"
out=$(under_load bash -c 'timeout 300 ssh "$@" wsos@127.0.0.1 release rollback --data '"$snap"' </dev/null' _ "${ssh_opts[@]}")
grep -q "back to the previous release without a reboot (requests held [0-9]* ms); /data is back to the snapshot" <<<"$out" ||
    fail "rollback --data $snap: $out"
res=$(grep '^RESULT' <<<"$out")
grep -Eq "short \{200: [0-9]+\}" <<<"$res" || fail "rollback --data: не все ответы 200: $res"
[[ $(get /schema) == 1 && $(get /) == v2 ]] || fail "после отката: схема $(get /schema || true), ответ $(get / || true)"
grep -q "^migrate-" <<<"$(snapshots)" && fail "снимок миграции остался после возврата к нему"
log_has "audit: .*release rollback --data $snap" || fail "нет записи журнала об откате с данными"
echo "ok   release rollback: без --data — отказ; с --data — код и данные назад: ${res#RESULT }"

# --- Совместимая, задание падает: том сам не возвращается, подсказка.
out=$(deploy v4 1 fail --live) && fail "v4 fail подменён: $out"
hint=$(grep -o 'ssh HOST volume restore migrate-[0-9a-f]*' <<<"$out") || fail "нет подсказки volume restore: $out"
[[ $(get /schema) == half ]] || fail "совместимая: схема $(get /schema || true)"
reboot_wait volume restore "${hint##* }" || fail "после volume restore не поднялся"
[[ $(get /schema) == 1 && $(get /) == v2 ]] || fail "после volume restore: схема $(get /schema || true), ответ $(get / || true)"
echo "ok   совместимая, задание упало: подсказка ${hint##* }, volume restore вернул схему 1"

# --- Пробная загрузка с mode = "exclusive", data_format 2.
out=$(MANIFEST_V=$work/mx.toml deploy v5 5 ok --no-reboot) || fail "v5: $out"
reboot_wait || fail "v5 не поднялся"
[[ $(get /) == v5 && $(get /schema) == 5 ]] || fail "v5: $(get / || true) $(get /schema || true)"
grep -q "migration snapshot migrate-.* (exclusive mode)" <<<"$(console release </dev/null)" ||
    fail "нет монопольного снимка: $(console release </dev/null)"
reboot_wait || fail "v5 после повторной загрузки не поднялся"
wait_log "snapshot migrate-.* kept: the state before the first attempt" $((30 * slow)) || fail "снимок переснят при повторной загрузке"
# Роль agent отменяет пробы «без данных»: здесь отмена вернула бы и /data.
ssh-keygen -q -t ed25519 -N "" -C agent -f "$keys/agent"
out=$(console "key add role=agent $(cat "$keys/agent.pub")" </dev/null) || fail "key add role=agent: $out"
out=$(timeout 60 ssh "${ssh_opts[@]/$keys\/client/$keys/agent}" wsos@127.0.0.1 release cancel </dev/null 2>&1) &&
    fail "role=agent отменил пробу с данными: $out"
grep -q "release cancel returns the data too" <<<"$out" || fail "role=agent, release cancel: $out"
[[ $(get /) == v5 && $(get /schema) == 5 ]] || fail "после отказа роли agent: $(get / || true) $(get /schema || true)"
echo "ok   role=agent: release cancel монопольной пробы — отказ, данные на месте"
out=$(console release cancel </dev/null) || fail "release cancel: $out"
grep -q "/data is back to snapshot migrate-.* (data_format 1)" <<<"$out" || fail "cancel: $out"
grep -q "programs are stopped until the reboot" <<<"$out" || fail "cancel: $out"
reboot_wait || fail "после отмены прежний выпуск не поднялся (data_format не вернулся?): $(grep -a 'ERROR' "$log" | tail -2)"
[[ $(get /) == v2 && $(get /schema) == 1 ]] || fail "после отмены: $(get / || true) $(get /schema || true)"
echo "ok   пробная загрузка с mode = exclusive: снимок не переснят, release cancel вернул данные и data_format"

# --- Монопольная подмена, выпуск отвечает 500 (P2-H1): откат по доле ошибок
# вернул бы том к снимку и стёр бы записи пробы, а 5xx может набрать и
# клиент извне. Поэтому проба удерживается, том не трогается.
out=$(deploy bad6 6 ok --live --exclusive) || fail "bad6: $out"
grep -q "is live after an exclusive migration" <<<"$out" || fail "bad6: $out"
for i in $(seq 30); do curl --silent --max-time 10 "$app_url/" >/dev/null || true; done
wait_log "trial release held, not reverted: " $((60 * slow)) || fail "проба с 5xx не удержана: $(grep -a 'boot:\|swap:' "$log" | tail -3)"
[[ $(get /schema) == 6 ]] || fail "удержание: схема $(get /schema || true): том откатан"
[[ $(curl --silent --max-time 10 "$app_url/") == bad6 ]] || fail "удержание: отвечает не bad6, выпуск откатан"
grep -q "trial" <<<"$(console release </dev/null)" || fail "удержанный выпуск не на пробе: $(console release </dev/null)"
grep -q "^boot_trial_held 1" <<<"$(console metrics </dev/null)" || fail "boot_trial_held не 1"
log_has "audit: .*trial held: " || fail "нет записи журнала об удержании"
# Решает владелец: код и данные назад.
out=$(console release rollback --data </dev/null) || fail "rollback --data: $out"
snap=$(grep -o 'confirm: release rollback --data migrate-[0-9a-f]*' <<<"$out" | awk '{print $NF}')
[[ -n $snap ]] || fail "rollback --data: нет имени снимка: $out"
out=$(console release rollback --data "$snap" </dev/null) || fail "rollback --data $snap: $out"
grep -q "/data is back to the snapshot" <<<"$out" || fail "rollback --data $snap: $out"
[[ $(get /schema) == 1 && $(get /) == v2 ]] || fail "после отката удержанной пробы: схема $(get /schema || true), ответ $(get / || true)"
echo "ok   монопольная подмена с 5xx: проба удержана, том не тронут; release rollback --data вернул код и данные"

# --- Пробная загрузка с монопольной миграцией не подтверждается (P2-M1):
# QEMU убит до подтверждения дважды. У пробы две загрузки: третья — снова
# прежний слот, и том до запуска программ возвращается к снимку миграции
# (иначе прежний выпуск с data_format 1 на данных формата 7 не запустится).
out=$(MANIFEST_V=$work/mx.toml deploy v7 7 ok --no-reboot) || fail "v7: $out"
reboot_wait || fail "v7 не поднялся"
[[ $(get /) == v7 && $(get /schema) == 7 ]] || fail "v7: $(get / || true) $(get /schema || true)"
boot || fail "v7, вторая пробная загрузка: не поднялся"
log_has "trial boot 2 of 2" || fail "нет второй пробной загрузки: $(grep -a 'release:' "$log" | tail -2)"
[[ $(get /) == v7 ]] || fail "вторая пробная загрузка: $(get / || true)"
boot || fail "после брошенной пробы прежний выпуск не поднялся: $(grep -a 'ERROR\|migrate:' "$log" | tail -3)"
log_has "was not confirmed in 2 boots: back to slot" || fail "загрузчик выпусков не вернулся к прежнему слоту"
log_has "migrate: WARNING: returning /data.* to snapshot migrate-" || fail "том не возвращён к снимку брошенной пробы"
log_has "audit: .*data returned to snapshot migrate-.*does not run any more" || fail "нет записи журнала о возврате тома"
[[ $(get /) == v2 && $(get /schema) == 1 ]] || fail "после брошенной пробы: $(get / || true) $(get /schema || true)"
echo "ok   проба с монопольной миграцией не подтверждена за 2 загрузки: прежний слот, том — к снимку"
cur=v2
fi
if part exit; then

# --- Программа ещё выходит: рядом с ней ничего не начинать.
keep='
[program.keep]
command = ["/bin/bun", "-e", "Bun.serve({ port: 7000, hostname: \"127.0.0.1\", fetch: () => new Response(\"keep\") })"]
profile = "bun"
listen = ["7000"]
stop_timeout_s = 2
'
manifest "$work/mk.toml" 1 "$keep"
manifest "$work/mk2.toml" 1 "${keep}env = [\"KEEP=2\"]"
for v in k1 k2; do
    out=$(MANIFEST_V=$work/mk.toml deploy $v 1 none --live) || fail "$v: $out"
    console release confirm </dev/null >/dev/null || fail "$v, release confirm"
done
log_has "keep: not changed, keeps running" || fail "keep перезапущена без причины"
# Помеха снимается, когда ядро уже отменило выпуск: прежний ждёт её выхода.
stuck() { # stuck ВЕРСИЯ СХЕМА МИГРАЦИЯ КЛЮЧИ…
    local before helper code=0
    before=$(grep -ac "keep is still stopping" "$log" || true)
    console volume snapshot fault-exit </dev/null >/dev/null || fail "volume snapshot fault-exit"
    {
        for ((i = 0; i < 300; i++)); do
            (($(grep -ac "keep is still stopping" "$log" || true) > before)) && break
            sleep 0.5
        done
        console volume drop fault-exit </dev/null >/dev/null
    } &
    helper=$!
    out=$(deploy "$@") && code=1
    wait "$helper" || fail "volume drop fault-exit"
    ((code == 0)) || fail "$1 подменён, хотя keep не вышла: $out"
    grep -q "keep is still stopping: the release is cancelled; .*the running release serves again" <<<"$out" || fail "$1: $out"
    up || fail "$1: прежний выпуск не поднялся"
    [[ $(get /) == k2 && $(get /schema) == 1 ]] || fail "$1: $(get / || true) $(get /schema || true)"
}
MANIFEST_V=$work/mk.toml stuck k3 3 ok --live --exclusive
log_lacks "migrating to schema 3" || fail "миграция началась, пока keep выходит"
echo "ok   оставленная программа ещё выходит: монопольная миграция не началась, прежний выпуск работает"
MANIFEST_V=$work/mk2.toml stuck k4 1 none --live
echo "ok   прежняя keep ещё выходит: новая рядом с ней не запущена, прежний выпуск работает"
out=$(MANIFEST_V=$work/mk2.toml deploy k5 1 none --live) || fail "k5: $out"
grep -q "is live after replacing keep in place" <<<"$out" || fail "k5: $out"
console release confirm </dev/null >/dev/null || fail "k5, release confirm"
echo "ok   keep вышла: замена на месте прошла"
cur=k5
fi
if part safety; then

# --- Отменённая проба до перезагрузки: её эпоха на том не попадает.
manifest "$work/me.toml" 1
sed -i '1i release_epoch = 5' "$work/me.toml"
out=$(MANIFEST_V=$work/me.toml deploy v9 1 none --no-reboot) || fail "v9: $out"
reboot_wait || fail "v9 не поднялся"
[[ $(get /) == v9 ]] || fail "v9: $(get / || true)"
out=$(console release cancel </dev/null) || fail "v9, release cancel: $out"
out=$(console boot confirm </dev/null) || fail "v9, boot confirm: $out"
log_has "the running release is not the one in effect" || fail "отменённая проба подтвердила загрузку как действующая"
reboot_wait || fail "после отменённой пробы $cur не поднялся: $(grep -a 'ERROR' "$log" | tail -2)"
[[ $(get /) == "$cur" && $(get /schema) == 1 ]] || fail "после отменённой пробы: $(get / || true)"
echo "ok   отменённая проба до перезагрузки: границы версий не подняты, $cur запустился"

# --- Отмена пробы, данные которой не вернуть.
out=$(MANIFEST_V=$work/mx.toml deploy v9x 9 ok --no-reboot) || fail "v9x: $out"
reboot_wait || fail "v9x не поднялся"
console volume snapshot fault-stop </dev/null >/dev/null || fail "volume snapshot fault-stop"
out=$(console release cancel </dev/null) && fail "отмена удалась, хотя программы не вышли: $out"
grep -q "programs still stopping" <<<"$out" || fail "отказ не говорит, кто не вышел: $out"
log_lacks "returning /data.* to snapshot" || fail "данные заменены под живой программой"
console volume drop fault-stop </dev/null >/dev/null || fail "volume drop fault-stop"
echo "ok   программы не вышли: данные не заменены"
console volume snapshot fault-restore </dev/null >/dev/null || fail "volume snapshot fault-restore"
out=$(console release cancel </dev/null) && fail "отмена без возврата данных удалась: $out"
grep -q "programs are stopped until the reboot" <<<"$out" || fail "отказ не говорит, что программы стоят: $out"
get / >/dev/null && fail "программы работают после остановки"
console volume drop fault-restore </dev/null >/dev/null || fail "volume drop fault-restore"
out=$(console release cancel </dev/null) || fail "повтор отмены: $out"
reboot_wait || fail "после отмены v9x $cur не поднялся: $(grep -a 'ERROR' "$log" | tail -2)"
[[ $(get /) == "$cur" && $(get /schema) == 1 ]] || fail "после отмены v9x: $(get / || true) $(get /schema || true)"
echo "ok   release cancel без возврата данных: сказано, что программы стоят, повтор удался"

# --- Монопольная миграция без снимка: все места снимков заняты.
out=$(MANIFEST_V=$work/mx.toml deploy v10 10 ok --no-reboot) || fail "v10: $out"
# Снимок прежней миграции ядро удалило бы само и заняло бы его место.
for old in $(grep -o '^migrate-[0-9a-f]*' <<<"$(snapshots)"); do
    console volume drop "$old" </dev/null >/dev/null || fail "volume drop $old"
done
full=0
while ((full < 20)) && console volume snapshot "full-$full" </dev/null >/dev/null 2>&1; do full=$((full + 1)); done
((full > 0 && full < 20)) || fail "места снимков не заполнились: $full"
leave reboot
boot_only
wait_log "programs held: no snapshot before the exclusive migration" $((90 * slow)) || fail "нет удержания без снимка: $(grep -a 'migrate:\|apps:' "$log" | tail -3)"
log_lacks "migrating to schema 10" || fail "миграция началась без снимка"
grep -q "no snapshot before the exclusive migration" <<<"$(console boot </dev/null)" || fail "boot не называет причину: $(console boot </dev/null)"
for ((i = 0; i < full; i++)); do console volume drop "full-$i" </dev/null >/dev/null || fail "volume drop full-$i"; done
up || fail "v10 не поднялся, когда место освободилось: $(grep -a 'migrate:' "$log" | tail -3)"
[[ $(get /) == v10 && $(get /schema) == 10 ]] || fail "v10: $(get / || true) $(get /schema || true)"
grep -q "^migrate-" <<<"$(snapshots)" || fail "v10: миграция прошла без снимка"
echo "ok   монопольная миграция: без места под снимок ждала, освободилось — прошла"

# --- Брошенная проба, а данные не возвращаются.
console volume snapshot fault-restore </dev/null >/dev/null || fail "volume snapshot fault-restore"
boot || fail "v10, вторая пробная загрузка"
boot_only
wait_log "programs held: .*/data is not back to its snapshot" $((90 * slow)) || fail "нет удержания без возврата: $(grep -a 'migrate:\|apps:' "$log" | tail -3)"
sleep $((3 * slow))
get / >/dev/null && fail "прежний выпуск запущен на данных новой схемы"
grep -q "is not back to its snapshot" <<<"$(console boot </dev/null)" || fail "boot не называет причину: $(console boot </dev/null)"
console volume drop fault-restore </dev/null >/dev/null || fail "volume drop fault-restore"
up || fail "после повтора возврата $cur не поднялся: $(grep -a 'migrate:' "$log" | tail -3)"
[[ $(get /) == "$cur" && $(get /schema) == 1 ]] || fail "после повтора: $(get / || true) $(get /schema || true)"
echo "ok   данные брошенной пробы не вернулись: $cur ждал и запустился после удачного повтора"

# --- Снимок подтверждённого выпуска остался, следующий — на пробе.
manifest "$work/mc.toml" 2
out=$(MANIFEST_V=$work/mx.toml deploy v11 11 ok --no-reboot) || fail "v11: $out"
reboot_wait || fail "v11 не поднялся"
console volume snapshot fault-forget </dev/null >/dev/null || fail "volume snapshot fault-forget"
out=$(console release confirm </dev/null) || fail "v11, release confirm: $out"
log_has "test: snapshot migrate-.* not dropped" || fail "отказ удаления снимка не сработал"
grep -q "^migrate-" <<<"$(snapshots)" || fail "снимок v11 удалён"
out=$(MANIFEST_V=$work/mc.toml deploy v12 11 none --no-reboot) || fail "v12: $out"
console volume drop fault-forget </dev/null >/dev/null || fail "volume drop fault-forget"
reboot_wait || fail "v12 не поднялся: $(grep -a 'migrate:\|ERROR' "$log" | tail -3)"
[[ $(get /) == v12 && $(get /schema) == 11 ]] || fail "данные подтверждённого выпуска потеряны: $(get / || true) $(get /schema || true)"
log_lacks "returning /data.* to snapshot" || fail "том возвращён к снимку подтверждённого выпуска"
wait_log "snapshot migrate-.* dropped: its release is confirmed" $((30 * slow)) || fail "ненужный снимок не удалён"
out=$(console release confirm </dev/null) || fail "v12, release confirm: $out"
echo "ok   снимок подтверждённого выпуска пережил подтверждение: данные на месте, снимок удалён загрузкой"

# --- Подмена на ходу упала, а данные не возвращаются.
console volume snapshot fault-restore </dev/null >/dev/null || fail "volume snapshot fault-restore"
out=$(MANIFEST_V=$work/mc.toml deploy v13 13 fail --live --exclusive) && fail "v13 подменён: $out"
grep -q "/data is not back to the snapshot" <<<"$out" || fail "v13: $out"
get / >/dev/null && fail "после неудачного возврата прежний выпуск запущен на полуготовой схеме"
console volume drop fault-restore </dev/null >/dev/null || fail "volume drop fault-restore"
reboot_wait || fail "v12 не поднялся после подмены: $(grep -a 'migrate:\|ERROR' "$log" | tail -3)"
[[ $(get /) == v12 && $(get /schema) == 11 ]] || fail "после подмены: $(get / || true) $(get /schema || true)"
echo "ok   подмена упала, данные не вернулись: v12 не запускался, перезагрузка вернула данные"

# --- Снимка миграции уже нет: отмена отказывает, пока программы работают.
out=$(MANIFEST_V=$work/mx.toml deploy v14 14 ok --no-reboot) || fail "v14: $out"
reboot_wait || fail "v14 не поднялся"
snap=$(grep -o '^migrate-[0-9a-f]*' <<<"$(snapshots)") || fail "v14: нет снимка миграции"
console volume drop "$snap" </dev/null >/dev/null || fail "volume drop $snap"
out=$(console release cancel </dev/null) && fail "отмена без снимка удалась: $out"
grep -q "snapshot $snap is gone: .*keeps running" <<<"$out" || fail "отказ без снимка: $out"
[[ $(get /) == v14 ]] || fail "отказ остановил программы: $(get / || true)"
echo "ok   release cancel без снимка миграции: отказ до остановки программ"

# --- Подтверждённый выпуск с невыполненным удалением снимка и испорченным слотом.
reboot_wait || true
console release cancel </dev/null >/dev/null || true
out=$(MANIFEST_V=$work/mx.toml deploy v15 15 ok --no-reboot) || fail "v15: $out"
reboot_wait || fail "v15 не поднялся"
console volume snapshot fault-forget </dev/null >/dev/null || fail "volume snapshot fault-forget"
out=$(console release confirm </dev/null) || fail "v15, release confirm: $out"
console volume drop fault-forget </dev/null >/dev/null || fail "volume drop fault-forget"
kill -9 $qemu
wait $qemu 2>/dev/null || true
# Чистые диски ядро раздаёт само: рядом с /db выпуски лягут не в releases.img.
python3 -I - "$work"/*.img <<'EOF' || fail "слот выпуска не испорчен"
import os, sys
path = next(p for p in sys.argv[1:] if open(p, "rb").read(8) == b"WSOSREL1")
with open(path, "r+b") as disk:
    active = disk.read(17)[16]
    assert active in (0, 1), active
    blocks = os.fstat(disk.fileno()).st_size // 4096
    disk.seek((1 + active * ((blocks - 1) // 2)) * 4096)
    disk.write(b"\xff" * 4096)
EOF
boot_only
wait_log "programs held: release .* was confirmed, and the release disk does not hold it" $((90 * slow)) ||
    fail "потерянный выпуск не замечен: $(grep -a 'migrate:\|release:' "$log" | tail -4)"
log_lacks "returning /data.* to snapshot" || fail "данные подтверждённого выпуска возвращены к снимку"
grep -q "^migrate-" <<<"$(snapshots)" || fail "снимок миграции удалён без решения владельца"
echo "ok   слот подтверждённого выпуска испорчен: данные на месте, программы ждут решения"

fi

if part db; then
# --- Базы в /db возвращаются вместе с /data.
db_snapshots() { console db </dev/null | grep -o 'snapshot migrate-[0-9a-z]*'; }
[[ $(get /dbfill) == filled ]] || fail "база не записана"
base_is=$(get /dbsum)
[[ $base_is == *" base" ]] || fail "сумма базы: $base_is"
same_db() { # same_db КОГДА
    [[ $(get /dbsum) == "$base_is" && $(get /schema) == 1 && $(get /) == "$cur" ]] ||
        fail "$1: $(get /dbsum || true) (было $base_is), схема $(get /schema || true), $(get / || true)"
}
out=$(deploy v3 2 fail --live --exclusive) && fail "упавшая миграция базы прошла: $out"
grep -q "/data is back to the snapshot before the migration; the running release serves again" <<<"$out" || fail "/db, задание упало: $out"
log_has "db: back to snapshot migrate-" || fail "/db не возвращалась: $(grep -a 'db:\|migrate:' "$log" | tail -5)"
same_db "/db после неудачи"
db_snapshots && fail "снимок /db остался"
reboot_wait || fail "после возврата /db не поднялся"
same_db "/db после неудачи и перезагрузки"
echo "ok   /db: миграция упала, базы и /data — как до неё, и после перезагрузки"
out=$(deploy v4 4 ok --live --exclusive) || fail "/db, v4: $out"
[[ $(get /) == v4 && $(get /dbsum) == *" base,fresh,moved" ]] || fail "/db, v4: $(get / || true) $(get /dbsum || true)"
db_snapshots >/dev/null || fail "нет снимка /db: $(console db </dev/null)"
out=$(console release rollback --data </dev/null) || fail "/db, rollback --data: $out"
grep -q "writes to /data and /db after" <<<"$out" || fail "/db, rollback --data: $out"
console release rollback --data "$(awk '/^confirm:/ {print $NF}' <<<"$out")" </dev/null >/dev/null || fail "/db, rollback --data"
same_db "/db после rollback --data"
db_snapshots && fail "снимок /db остался после отката"
echo "ok   /db: release rollback --data"
out=$(MANIFEST_V=$work/mx.toml deploy v5 5 ok --no-reboot) || fail "/db, v5: $out"
reboot_wait || fail "/db: v5 не поднялся"
[[ $(get /) == v5 && $(get /dbsum) == *" base,fresh,moved" ]] || fail "/db, v5: $(get / || true) $(get /dbsum || true)"
# Питание пропадает, когда /db уже у снимка, а /data ещё нет.
console volume snapshot fault-between </dev/null >/dev/null || fail "volume snapshot fault-between"
out=$(console release cancel </dev/null) && fail "/db: отмена удалась: $out"
grep -q "test: /db is back, /data is not" <<<"$out" || fail "/db, release cancel: $out"
console volume drop fault-between </dev/null >/dev/null || fail "volume drop fault-between"
kill -9 $qemu
wait $qemu 2>/dev/null || true
boot || fail "/db: v5 не поднялся после обрыва: $(grep -a 'migrate:\|ERROR' "$log" | tail -3)"
[[ $(get /) == v5 ]] || fail "/db: проба после обрыва: $(get / || true)"
out=$(console release cancel </dev/null) || fail "/db, release cancel: $out"
grep -q "/db is back to the same snapshot" <<<"$out" || fail "/db, release cancel: $out"
reboot_wait || fail "/db: после отмены прежний выпуск не поднялся"
same_db "/db после отмены"
db_snapshots && fail "снимок /db остался после отмены"
echo "ok   /db: обрыв между двумя дисками, release cancel пробной загрузки"
out=$(deploy v6 1 ok --live) || fail "/db, v6: $out"
db_snapshots >/dev/null || fail "нет снимка /db перед совместимой: $(console db </dev/null)"
console release confirm </dev/null >/dev/null || fail "/db, release confirm"
wait_log "migrate: snapshot migrate-.* dropped: the release is confirmed" $((30 * slow)) || fail "снимок не удалён подтверждением"
db_snapshots && fail "снимок /db пережил подтверждение"
[[ $(get /dbsum) == *" base,fresh,moved" ]] || fail "/db после подтверждения: $(get /dbsum || true)"
cur=v6
# Место снимка нужно программам: совместимая миграция его отдаёт.
room=$(slow_get /dbflood) || fail "/dbflood"
[[ $(slow_get /dbbulk) == filled ]] || fail "большой файл в /db"
out=$(deploy v7 1 ok --live) || fail "/db, v7: $out"
cur=v7
db_snapshots >/dev/null || fail "нет снимка /db перед v7: $(console db </dev/null)"
[[ $(get /dbfill) == filled ]] || fail "запись в /db после снимка"
held=$(slow_get /dbflood) || fail "/dbflood при снимке"
log_has "db: WARNING: programs need the space of the migration snapshot" || fail "снимок не отдан: вошло $held МиБ, без него $room"
db_snapshots && fail "отданный снимок остался"
((held > room - 32)) || fail "место не вернулось: вошло $held МиБ, без снимка $room"
out=$(console release rollback --data </dev/null) && fail "откат без снимка /db: $out"
grep -q "/db has no snapshot migrate-.* any more" <<<"$out" || fail "/db, отказ отката: $out"
console release confirm </dev/null >/dev/null || fail "/db, confirm v7"
echo "ok   /db: снимок уступает место программам ($held из $room МиБ), откат с данными отказан"
[[ $(get /dbfill) == filled ]] || fail "запись в /db после снимка"
echo "ok   /db: подтверждение удаляет снимок"
fi

if part partial; then
# --- Данные изменил вызов без удачного ответа: задание — partial-change.
partial() { # partial СЛУЧАЙ → манифест
    sed '/^\[job.migrate\]/,$ s|^command = .*|command = ["/app/partial-change", "'"$1"'"]|' \
        "$work/m.toml" >"$work/m-$1.toml"
    echo "$work/m-$1.toml"
}
back() { # back СЛУЧАЙ — снимок есть, и откат к нему проходит
    local out snap
    snap=$(grep -o '^migrate-[0-9a-f]*' <<<"$(snapshots)") || fail "$1: снимок не сохранён"
    out=$(console release rollback --data "$snap" </dev/null) || fail "$1, rollback --data: $out"
}
out=$(MANIFEST_V=$(partial mprotect) deploy p1 2 none --live --exclusive) || fail "mprotect: $out"
grep -q "^job migrate| mprotect: ENOMEM, the page is written" <<<"$out" || fail "mprotect, задание: $out"
[[ $(get /) == p1 && $(get /schema) == 2 ]] || fail "mprotect: $(get / || true) $(get /schema || true)"
grep -q "the migration changed nothing" <<<"$out" && fail "mprotect: изменение не замечено: $out"
back mprotect
[[ $(get /) == "$cur" && $(get /schema) == 1 ]] || fail "mprotect, после отката: $(get / || true) $(get /schema || true)"
echo "ok   mprotect с пропуском в диапазоне: запись замечена, откат вернул /data"

[[ $(slow_get /dbfill) == filled ]] || fail "файл /db не записан"
was=$(slow_get /dbsum)
out=$(MANIFEST_V=$(partial exit) deploy p2 1 none --live --exclusive) || fail "оборванная запись: $out"
grep -q "^job migrate| exit: the write is cut short" <<<"$out" || fail "оборванная запись, задание: $out"
[[ $(get /) == p2 && $(slow_get /dbsum) != "$was" ]] || fail "оборванная запись: файл прежний, $(get / || true)"
grep -q "the migration changed nothing" <<<"$out" && fail "оборванная запись: изменение не замечено: $out"
back exit
[[ $(get /) == "$cur" && $(slow_get /dbsum) == "$was" ]] || fail "оборванная запись, после отката: $(get / || true) $(slow_get /dbsum || true), было $was"
echo "ok   запись в /db, оборванная выходом: замечена, откат вернул /db"
fi

if part large; then
# --- Две копии /data в память не помещаются.
[[ $(slow_get /fill) == filled ]] || fail "большой файл не записан"
whole=$(slow_get /sum)
[[ $whole == *" false" ]] || fail "сумма большого файла: $whole"
out=$(deploy v3 2 big --live --exclusive) && fail "упавшая миграция большого тома прошла: $out"
grep -q "/data is back to the snapshot before the migration; the running release serves again" <<<"$out" ||
    fail "большой том, задание упало: $out"
wait_log "read in place of the current files" $((10 * slow)) || fail "снимок прочитан рядом с нынешними файлами"
[[ $(get /schema) == 1 && $(get /) == "$cur" && $(slow_get /sum) == "$whole" ]] ||
    fail "большой том после неудачи: $(get /schema || true) $(get / || true) $(slow_get /sum || true), было $whole"
grep -q "^migrate-" <<<"$(snapshots)" && fail "снимки миграции остались: $(snapshots)"
reboot_wait || fail "после возврата большого тома не поднялся"
[[ $(get /schema) == 1 && $(slow_get /sum) == "$whole" ]] ||
    fail "большой том после перезагрузки: $(get /schema || true) $(slow_get /sum || true), было $whole"
echo "ok   /data больше половины памяти файлов: неудачная миграция возвращена, после перезагрузки то же"
# Возврат, который оборвал сбой, оставил свой снимок.
out=$(deploy v4 4 ok --live --exclusive) || fail "большой том, v4: $out"
[[ $(get /) == v4 && $(get /schema) == 4 ]] || fail "большой том, v4: $(get / || true) $(get /schema || true)"
console volume snapshot migrate-undone </dev/null >/dev/null || fail "volume snapshot"
snap=$(grep -o '^migrate-[0-9a-f]\{12,\}' <<<"$(snapshots)")
out=$(console release rollback --data "$snap" </dev/null) || fail "большой том, rollback --data: $out"
grep -q "/data is back to the snapshot" <<<"$out" || fail "большой том, rollback --data: $out"
[[ $(get /schema) == 1 && $(get /) == "$cur" && $(slow_get /sum) == "$whole" ]] || fail "большой том после отката: $(get /schema || true)"
grep -q "^migrate-" <<<"$(snapshots)" && fail "снимки миграции остались: $(snapshots)"
echo "ok   большой том: release rollback --data, снимок оборванного возврата убран"
# Записи после возврата доходят до диска; отмена пробной загрузки.
out=$(MANIFEST_V=$work/mx.toml deploy v5 5 ok --no-reboot) || fail "большой том, v5: $out"
reboot_wait || fail "большой том: v5 не поднялся"
[[ $(get /) == v5 && $(get /schema) == 5 ]] || fail "большой том, v5: $(get / || true) $(get /schema || true)"
out=$(console release cancel </dev/null) || fail "большой том, release cancel: $out"
grep -q "/data is back to snapshot migrate-.* (data_format 1)" <<<"$out" || fail "большой том, release cancel: $out"
reboot_wait || fail "большой том: после отмены прежний выпуск не поднялся"
[[ $(get /) == "$cur" && $(get /schema) == 1 && $(slow_get /sum) == "$whole" ]] || fail "большой том после отмены: $(get /schema || true)"
echo "ok   большой том: release cancel пробной загрузки вернул данные и data_format"
# Файлы из памяти отпущены, а снимок не прочёлся. Владелец его удаляет — данные
# остаются как есть, и программы не должны увидеть вместо них пустой том.
console volume snapshot fault-reload </dev/null >/dev/null || fail "volume snapshot fault-reload"
out=$(deploy v6 6 big --live --exclusive) && fail "упавшая миграция прошла: $out"
grep -q "/data is not back to the snapshot: test" <<<"$out" || fail "большой том, снимок не прочёлся: $out"
get / >/dev/null && fail "программа запущена без файлов"
leave reboot
boot_only
wait_log "programs held: .*/data is not back to its snapshot (test)" $((90 * slow)) || fail "после перезагрузки: $(grep -a 'migrate:' "$log" | tail -3)"
snap=$(grep -o '^migrate-[0-9a-f]\{12,\}' <<<"$(snapshots)")
leave volume drop "$snap"
log_has "the files of /data are still on the disk: a reboot reads them again" || fail "снимок удалён: $(grep -a 'migrate:' "$log" | tail -3)"
boot_only
# Схему задание первой версии ставит при загрузке заново; след миграции — файлы.
for ((i = 0; i < 60 * slow; i++)); do [[ $(get /) == "$cur" ]] && break; sleep 1; done
sum=$(slow_get /sum) || fail "нет данных после удаления снимка: $(grep -a 'volume:\|ERROR' "$log" | tail -3)"
[[ $sum == *" true" && $sum != "$whole" ]] || fail "данные после удаления снимка: $sum"
echo "ok   большой том: возврат не удался, снимок удалён владельцем — программы видят данные, а не пустой том"
fi

log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
cat $(ls "$log".boot* 2>/dev/null) "$log" >"$work/all.log"
no_panic "$work/all.log" || fail "ошибка в логе ядра"
echo "ok   migrate"
