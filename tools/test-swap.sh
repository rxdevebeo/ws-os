#!/usr/bin/env bash
# Подмена выпуска на ходу (этап 15, kernel/src/swap.rs) в QEMU: Bun за
# входной точкой, instances = 2, том /data, задание before.
#   - tools/wsos deploy --live под нагрузкой: все ответы 200, медленные
#     запросы, начатые до переключения, доходят от старой версии; после —
#     отвечает новая; запись старой версии в /data видна новой; задание
#     before прошло в новом поколении; старое поколение освобождено;
#   - неудачное задание before: подмена отменена, работает прежняя версия,
#     записанный выпуск отменён;
#   - следующая подмена (поколение > 1) и его освобождение; release confirm;
#     после перезагрузки работает подменённый выпуск;
#   - манифест с тем, что читается только при загрузке (cache_mib): отказ с
#     подсказкой reboot (остальное — tools/test-manifest-live.sh);
#   - кэш ответов входной точки: после подмены ответы прежней версии не
#     отдаются (обзор ядра 8 декабря 2026, находка 7);
#   - release set из другого сеанса, пока идёт release live, — отказ, и
#     подмена включает свой выпуск (находка 4), даже если её SSH оборвался;
#   - диск выпусков замолчал, и SSH с release set оборвался: программы
#     отвечают;
#   - прежнее поколение держится в памяти до подтверждения: release rollback
#     во время пробы — назад к нему без перезагрузки, под нагрузкой без
#     ошибок;
#   - на пробе вызов вне профиля (setpriority) — ENOSYS и строка в логе,
#     процесс жив (режим «только в лог», FAILURES П7);
#   - сборка с пробой 20 с (FEATURES=short-trial): падающий после старта
#     выпуск откатывается к прежнему поколению сам, без перезагрузки; проба
#     с вызовом вне профиля не подтверждается сама, ждёт release confirm;
#   - после отмены пробы, включённой перезагрузкой, в её слот кладут новый выпуск: он включается;
#   - release confirm во время отката не принят, после перезагрузки работает
#     прежний выпуск.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip swap: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
source tools/env.sh
source tools/qemu-server.sh

work=out/test-swap
keys=$work/ssh
secrets=$work/secrets
rm -rf "$work" out/test-swap.log.boot*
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

# Приложение: версия — в коде слоя приложения; /work?ms=N — медленный
# ответ; первая версия пишет в том, следующие его читают (/shared).
# Задание before дописывает версию в /data/migrations; у версии "bad" оно
# падает.
app() { # app ВЕРСИЯ → каталог
    local d=$work/app-$1
    mkdir -p "$d"
    cat >"$d/live.js" <<EOF
import { appendFileSync, existsSync, readFileSync, statSync, writeFileSync } from "fs";
const VERSION = "$1";
if (!existsSync("/data/first")) writeFileSync("/data/first", VERSION);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
Bun.serve({
  port: VERSION === "fixed" ? 3000 : Number(process.env.PORT ?? 3000),
  async fetch(req) {
    const u = new URL(req.url);
    if (u.pathname === "/work") {
      await sleep(Number(u.searchParams.get("ms") ?? 1000));
      return new Response(VERSION + " work");
    }
    if (u.pathname === "/nice") {
      try {
        (await import("os")).setPriority(0, 5);
        return new Response("ok");
      } catch (e) {
        return new Response(String(e?.code));
      }
    }
    if (u.pathname === "/cached") return new Response(VERSION, { headers: { "Cache-Control": "public, s-maxage=600" } });
    if (u.pathname === "/base-time") return new Response(String(statSync("/etc/base-file").mtimeMs / 1000));
    if (u.pathname === "/shared") return new Response(readFileSync("/data/first", "utf8") + " " + readFileSync("/data/migrations", "utf8").trim());
    return new Response(VERSION);
  },
});
console.log("listening: " + VERSION);
// Позже, чем успеет подняться второй экземпляр, но в пределах пробы (20 с).
if (VERSION === "crash") setTimeout(() => process.exit(1), 10_000);
EOF
    cat >"$d/migrate.js" <<EOF
import { appendFileSync } from "fs";
if ("$1" === "bad") { console.log("migration failed"); process.exit(3); }
if ("$1" === "slow") await new Promise((r) => setTimeout(r, 8000));
appendFileSync("/data/migrations", "$1\n");
EOF
    # near ждёт app (after): пишет, что уже есть в томе к её запуску.
    cat >"$d/near.js" <<EOF
import { readFileSync } from "fs";
const seen = readFileSync("/data/migrations", "utf8").trim().split("\\n").join(",");
console.log("near $1 sees " + seen);
setInterval(() => {}, 1 << 30);
EOF
    echo "$d"
}
manifest() { # manifest ФАЙЛ [ЛИШНЕЕ]
    cat >"$1" <<EOF
volume = true
audit = true
cache_mib = 1
gateway_rate_per_ip = 1000000
gateway_burst_per_ip = 2000000
gateway_conns_per_ip = 64

[program.app]
command = ["/bin/bun", "/app/live.js"]
profile = "bun"
port = 3000
instances = 2
stop_timeout_s = 15
${2:-}

[job.migrate]
command = ["/bin/bun", "/app/migrate.js"]
profile = "bun"
before = "app"

[program.near]
command = ["/bin/bun", "/app/near.js"]
profile = "bun"
after = ["app"]
data = "app"
data_read_only = true
EOF
}
manifest "$work/m.toml"
manifest "$work/other.toml"
sed -i 's/^cache_mib = 1$/cache_mib = 2/' "$work/other.toml"
{ read -r base; read -r layer; } < <(tools/rootfs-layers.sh "$rootfs" "$(app v1)")
mkdir -p "$base/etc"
echo base >"$base/etc/base-file"
touch -d @1600000001 "$base/etc/base-file"

# Образ — с сайтом, выпуски — без него, как после tools/hetzner.sh deploy:
# выпуск без своего сайта берёт сайт образа, и подмена на ходу это знает.
export RAMDISK=out/content.img ROOTFS=$layer BASE=$base SECRETS=$secrets MANIFEST=$work/m.toml MEMORY=2G CPU=max SMP=2 TIMEOUT=600 APP_PORT=3000 \
    DATA_DISK=$work/data.img RELEASE_DISK=$work/releases.img
trap 'rm -rf "$keys"; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
app_url=http://127.0.0.1:$((HOST_PORT + 2))
ssh_opts=(-F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
    -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client")
console() { timeout 300 ssh "${ssh_opts[@]}" wsos@127.0.0.1 "$@"; }
# Без KVM (TCG) машина в разы медленнее: сроки ожидания длиннее.
slow=1
[[ ${WSOS_QEMU_ACCEL:-auto} != tcg && -w /dev/kvm ]] || slow=8
deploy() { # deploy ВЕРСИЯ [ключи wsos deploy]
    local v=$1
    shift
    WSOS_SSH_KEY=$keys/client WSOS_SSH_PORT=$((HOST_PORT + 1)) WSOS_SSH_INSECURE=1 WSOS_RELEASE_KEY=$work/release \
        tools/wsos deploy wsos@127.0.0.1 --untested --manifest "${MANIFEST_V:-$work/m.toml}" --base "$base" --app "$(app "$v")" "$@" 2>&1
}
get() { curl --silent --fail --max-time 10 "$app_url$1"; }
boot() {
    if [[ -n ${qemu:-} ]]; then
        kill $qemu 2>/dev/null || true
        wait $qemu 2>/dev/null || true
        cp "$log" "$log.boot$n"
    fi
    n=$((${n:-0} + 1))
    start_server swap
    for ((i = 0; i < 120 * slow; i++)); do
        get / >/dev/null && break
        sleep 1
    done
}

# Нагрузка во время команды: 8 потоков коротких запросов, 4 медленных
# (/work 5 с), начатых перед командой. Печатает коды и версии ответов.
under_load() { # under_load КОМАНДА...
    python3 -I - "$app_url" "$@" <<'EOF'
import collections, subprocess, sys, threading, time, urllib.request, urllib.error
app, cmd = sys.argv[1], sys.argv[2:]
codes, versions, slow = collections.Counter(), collections.Counter(), collections.Counter()
stop = threading.Event()
def get(path):
    try:
        with urllib.request.urlopen(app + path, timeout=60) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, ""
    except Exception as e:
        return type(e).__name__, ""
def short():
    while not stop.is_set():
        code, body = get("/")
        codes[code] += 1
        versions[body] += 1
def slow_one(n):
    # Разные адреса: одинаковые GET кэш ответов склеивает и выполняет по
    # одному (как proxy_cache_lock у nginx) — часть ушла бы после команды.
    code, body = get(f"/work?ms=5000&n={n}")
    slow[f"{code} {body}"] += 1
threads = [threading.Thread(target=short) for _ in range(8)]
for t in threads: t.start()
time.sleep(1)
slows = [threading.Thread(target=slow_one, args=(n,)) for n in range(4)]
for t in slows: t.start()
# Чтобы все дошли до программы раньше команды и на загруженной машине.
time.sleep(1.5)
out = subprocess.run(cmd, capture_output=True, text=True, stdin=subprocess.DEVNULL)
time.sleep(1)
stop.set()
for t in threads + slows: t.join()
print(out.stdout + out.stderr)
print(f"RESULT rc {out.returncode} short {dict(codes)} versions {dict(versions)} slow {dict(slow)}")
EOF
}

boot
[[ $(get /) == v1 ]] || fail "v1 не отвечает: $(get / || true)"
[[ $(get /shared) == "v1 v1" ]] || fail "v1: /shared: $(get /shared || true)"
[[ $(get /cached) == v1 && $(get /cached) == v1 ]] || fail "v1: /cached"
[[ $(get /base-time) == 1600000001 ]] || fail "время файла базы: $(get /base-time || true)"
echo "ok   образ: v1 за входной точкой, задание before прошло, время файла базы — как при сборке"

# Та же база, собранная позже: сервер узнаёт её, а время берёт новое.
touch -d @1600000002 "$base/etc/base-file"
export work keys base HOST_PORT
export -f deploy app
out=$(under_load bash -c 'deploy v2 --live')
grep -q "release [0-9a-f]* is live" <<<"$out" || fail "deploy --live: $out"
res=$(grep '^RESULT' <<<"$out")
grep -Eq "short \{200: [0-9]+\}" <<<"$res" || fail "не все ответы 200: $res"
grep -q "slow {'200 v1 work': 4}" <<<"$res" || fail "медленные запросы v1 не дошли: $res"
grep -q "'v2'" <<<"$res" || fail "новая версия не отвечала под нагрузкой: $res"
for i in 1 2 3 4 5 6; do
    [[ $(get /) == v2 ]] || fail "после подмены ответ не v2: $(get / || true)"
done
[[ $(get /base-time) == 1600000002 ]] || fail "время файла базы после подмены: $(get /base-time || true)"
shared=$(get /shared)
[[ $shared == "v1 v1"* && $shared == *v2 ]] || fail "том не общий или before не прошёл в новом поколении: $shared"
wait_log "swap: generation 0 stopped in" $((30 * slow)) || fail "поколение 0 не остановлено: $(grep -a 'swap:' "$log")"
! grep -aq "swap: generation 0 freed" "$log" || fail "поколение 0 освобождено до подтверждения (нечем откатиться)"
log_has "app.*generation 0 stopped with code" || fail "старые экземпляры не остановлены надзором"
echo "ok   deploy --live под нагрузкой: ${res#RESULT }"
[[ $(get /cached) == v2 ]] || fail "кэш входной точки отдал ответ прежней версии: $(get /cached || true)"
echo "ok   кэш входной точки после подмены — ответы новой версии"
# Прежний app слушает всё это время, но ждали нового: с его миграцией.
wait_log "near v2 sees .*v2" $((30 * slow)) || fail "near v2 не дождалась нового app: $(grep -a 'near v2 sees' "$log")"
echo "ok   after при подмене ждёт новое поколение соседа, а не прежнее"
echo "ok   том общий, before в новом поколении: $shared; $(grep -ao 'generation 0 stopped in [0-9]* ms' "$log")"

# Проба выпуска — режим «только в лог» (FAILURES П7): вызов вне профиля
# bun отвечает ENOSYS и пишется в лог, процесс жив.
# Bun отдаёт ENOSYS из os.setPriority как ERR_SYSTEM_ERROR.
out=$(get /nice) || fail "setpriority на пробе: процесс не ответил"
[[ $out == ENOSYS || $out == ERR_SYSTEM_ERROR ]] || fail "setpriority на пробе: $out"
wait_log "syscall 141 (setpriority) is outside profile bun: ENOSYS (trial release: logged only" $((10 * slow)) ||
    fail "нет строки о вызове на пробе: $(grep -a 'setpriority' "$log" | tail -2)"
log_lacks "setpriority) is outside profile bun: killed" || fail "на пробе процесс завершён"
[[ $(get /) == v2 ]] || fail "после вызова вне профиля v2 не отвечает"
echo "ok   проба выпуска: вызов вне профиля — ENOSYS и строка в логе, процесс жив"

out=$(console release confirm </dev/null) || fail "release confirm: $out"
wait_log "swap: generation 0 freed" $((30 * slow)) || fail "поколение 0 не освобождено после подтверждения: $(grep -a 'swap:' "$log")"
out=$(deploy bad --live) && fail "выпуск с падающим before подменён: $out"
grep -q "before job [a-z-]* failed with code 3 (its output: ssh HOST log): the release is cancelled" <<<"$out" || fail "bad: $out"
[[ $(get /) == v2 ]] || fail "после неудачи не v2: $(get / || true)"
out=$(console release </dev/null)
grep -q "trial" <<<"$out" && fail "неудачный выпуск остался на пробе: $out"
wait_log "swap: generation 2 freed" $((30 * slow)) || fail "неудачное поколение не освобождено: $(grep -a 'swap:' "$log")"
echo "ok   before упал: подмена отменена, работает v2, выпуск отменён"

out=$(deploy v3 --live) || fail "v3: $out"
[[ $(get /) == v3 ]] || fail "v3 не отвечает: $(get / || true)"
out=$(console release confirm </dev/null) || fail "release confirm v3: $out"
wait_log "swap: generation 1 freed" $((30 * slow)) || fail "поколение 1 не освобождено: $(grep -a 'swap:' "$log")"
echo "ok   v3: поколение 3 в работе, подтверждён, поколение 1 освобождено"

# Откат пробы вручную: назад к поколению 3 без перезагрузки, под нагрузкой.
out=$(deploy v5 --live) || fail "v5: $out"
[[ $(get /) == v5 ]] || fail "v5 не отвечает: $(get / || true)"
out=$(under_load bash -c 'timeout 300 ssh "$@" wsos@127.0.0.1 release rollback </dev/null' _ "${ssh_opts[@]}")
grep -q "back to the previous release without a reboot" <<<"$out" || fail "release rollback: $out"
res=$(grep '^RESULT' <<<"$out")
grep -Eq "short \{200: [0-9]+\}" <<<"$res" || fail "rollback: не все ответы 200: $res"
grep -q "slow {'200 v5 work': 4}" <<<"$res" || fail "rollback: медленные запросы v5 не дошли: $res"
for i in 1 2 3 4; do
    [[ $(get /) == v3 ]] || fail "после отката ответ не v3: $(get / || true)"
done
out=$(console release </dev/null)
grep -q "trial" <<<"$out" && fail "откаченный выпуск остался на пробе: $out"
wait_log "swap: generation 4 freed" $((30 * slow)) || fail "поколение 4 не освобождено после отката: $(grep -a 'swap:' "$log")"
log_has "audit: .* release reverted: generation 3 in service" || fail "нет записи отката в журнале"
echo "ok   release rollback во время пробы: v3 снова в работе без перезагрузки: ${res#RESULT }"

# Второй сеанс пишет выпуск, пока идёт подмена (before — 8 с): отказ.
# Клиент подмены исчезает на середине: она доходит до конца без него.
export -f deploy app
setsid bash -c 'deploy slow --live' >"$work/slow.out" 2>&1 &
slow_pid=$!
wait_log "swap: release .* as generation 5" $((120 * slow)) || fail "подмена slow не началась"
out=$(deploy v9 --live) && fail "release set во время release live принят: $out"
grep -q "another release set or release live is in progress" <<<"$out" || fail "второй сеанс: $out"
kill -9 -- "-$slow_pid"
wait $slow_pid 2>/dev/null || true
grep -aq "swap: generation 5 in service" "$log" && fail "подмена кончилась раньше обрыва: нечего проверять"
wait_log "swap: generation 5 in service" $((60 * slow)) || fail "подмена не дошла до конца после обрыва SSH: $(grep -a 'swap:' "$log" | tail -5)"
wait_log "swap: generation 3 stopped" $((60 * slow)) || fail "прежнее поколение не остановлено после обрыва SSH"
for i in 1 2 3 4; do
    [[ $(get /) == slow ]] || fail "после подмены не slow: $(get / || true)"
done
out=$(console release confirm </dev/null) || fail "release confirm slow: $out"
echo "ok   release set из другого сеанса во время release live — отказ; SSH оборван посреди подмены — она дошла до конца"

# Диск выпусков замолкает, и клиент release set исчезает: программы отвечают.
throttle() {
    python3 tools/qmp.py "127.0.0.1:$((HOST_PORT + 4))" block_set_io_throttle \
        "{\"device\":\"releases\",\"bps\":$1,\"bps_rd\":0,\"bps_wr\":0,\"iops\":0,\"iops_rd\":0,\"iops_wr\":0}" >/dev/null
}
throttle 1
setsid bash -c 'deploy v9 --no-reboot' >"$work/cut.out" 2>&1 &
cut_pid=$!
sleep $((5 * slow))
kill -0 $cut_pid 2>/dev/null || fail "release set кончился при молчащем диске: $(cat "$work/cut.out")"
kill -9 -- "-$cut_pid"
wait $cut_pid 2>/dev/null || true
for ((i = 0; i < 20; i++)); do
    curl --silent --fail --max-time 3 "$app_url/" >/dev/null || fail "диск выпусков молчит, SSH оборван: программа не ответила за 3 с"
    sleep 0.5
done
throttle 0
echo "ok   диск выпусков молчит, SSH оборван посреди release set: программы отвечают"

# Порт — число в коде: второму экземпляру он не достаётся.
out=$(deploy fixed --live) && fail "выпуск, где второй экземпляр не слушает, подменён: $out"
grep -q "new instances did not start listening" <<<"$out" || fail "fixed: $out"
log_has "port 3000 belongs to another instance: listen on the port from PORT" || fail "нет подсказки о PORT: $(grep -a 'app.1' "$log" | tail -3)"
[[ $(get /) == slow ]] || fail "после неудачи не slow: $(get / || true)"
echo "ok   порт числом в коде при двух экземплярах: выпуск отменён, в логе — причина"

out=$(MANIFEST_V=$work/other.toml deploy v4 --live) && fail "манифест с другим cache_mib подменён: $out"
grep -q "applies only with a reboot.*cache_mib changed" <<<"$out" || fail "другой манифест: $out"
out=$(console release cancel </dev/null) || true
[[ $(get /) == slow ]] || fail "после отказа не slow"
echo "ok   то, что ядро читает только при загрузке: отказ с подсказкой reboot"

out=$(console reboot </dev/null) || true
for ((i = 0; i < 30; i++)); do kill -0 $qemu 2>/dev/null || break; sleep 1; done
boot
[[ $(get /) == slow ]] || fail "после перезагрузки не slow: $(get / || true)"
echo "ok   перезагрузка: работает подменённый и подтверждённый выпуск"

# Проба 20 с: выпуск падает после старта — откат к прежнему поколению сам.
export FEATURES=short-trial
boot
[[ $(get /) == slow ]] || fail "short-trial: после перезагрузки не slow: $(get / || true)"
wait_log "boot: boot confirmed" $((60 * slow)) || fail "short-trial: загрузка не подтверждена"
out=$(deploy crash --live) || fail "crash: $out"
wait_log "swap: generation 0 in service again" $((90 * slow)) || fail "нездоровая проба не откачена: $(grep -a 'swap:\|boot:' "$log" | tail -6)"
log_has "trial release unhealthy after 20 s: .*app.*crashed" || fail "нет причины отката: $(grep -a 'swap:' "$log" | tail -3)"
for i in 1 2 3 4; do
    [[ $(get /) == slow ]] || fail "после автоотката ответ не slow: $(get / || true)"
done
log_lacks "rebooting into the release in effect" || fail "автооткат перезагрузил машину"
out=$(console release </dev/null)
grep -q "trial" <<<"$out" && fail "откаченный выпуск остался на пробе: $out"
echo "ok   нездоровая проба (падает после старта): назад к прежнему поколению без перезагрузки"

# Проба с вызовом вне профиля сама не подтверждается и не откатывается
# (разбор атак 2026-12-15, п. 2): решает владелец.
# Падение выпуска crash не старше минуты (QUIET_MS) — проба нездорова
# и откатится: переждать.
sleep 65
out=$(deploy v2 --live) || fail "v2 на короткой пробе: $out"
out=$(get /nice) || fail "setpriority на короткой пробе: процесс не ответил"
wait_log "trial release not confirmed automatically: app: 1 system calls outside the profile" $((90 * slow)) ||
    fail "проба с вызовом вне профиля не удержана: $(grep -a 'boot:\|swap:' "$log" | tail -4)"
[[ $(get /) == v2 ]] || fail "удержанная проба не отвечает: $(get / || true)"
out=$(console release </dev/null)
grep -q "trial" <<<"$out" || fail "удержанная проба подтверждена сама: $out"
out=$(console release confirm </dev/null) || fail "release confirm удержанной пробы: $out"
out=$(console release </dev/null)
grep -q "trial" <<<"$out" && fail "после release confirm проба осталась: $out"
echo "ok   проба с вызовом вне профиля ждёт release confirm, не подтверждается сама"

# Проба, включённая перезагрузкой, отменена, но работает (прежнего поколения в
# памяти нет): в её слот кладут следующий выпуск, и тот включается на ходу, а
# не считается уже работающим.
unset FEATURES
out=$(deploy v3 --no-reboot) || fail "v3 перед отменой: $out"
out=$(console reboot </dev/null) || true
for ((i = 0; i < 30; i++)); do kill -0 $qemu 2>/dev/null || break; sleep 1; done
boot
[[ $(get /) == v3 ]] || fail "проба после перезагрузки: не v3: $(get / || true)"
out=$(console release cancel </dev/null) || fail "release cancel идущей пробы: $out"
[[ $(get /) == v3 ]] || fail "после отмены отвечает не v3: $(get / || true)"
out=$(deploy slow --live) || fail "выпуск в слот отменённой пробы: $out"
[[ $(get /) == slow ]] || fail "в слот отменённой пробы: не slow: $(get / || true)"
out=$(console release confirm </dev/null) || fail "release confirm после отменённой пробы: $out"
echo "ok   выпуск в слот отменённой, но работающей пробы включается на ходу"

# Подтверждение, пока идёт откат: действующим остаётся прежний выпуск. Оба
# сеанса SSH открыты заранее: вход на загруженной машине длиннее отката, а лог
# отстаёт.
session() { # ИМЯ: сеанс, команды — в $work/ИМЯ.in, ответы — в $work/ИМЯ.out
    rm -f "$work/$1.in"
    mkfifo "$work/$1.in"
    console <"$work/$1.in" >"$work/$1.out" 2>&1 &
}
answered() { # ИМЯ ОБРАЗЕЦ
    for ((i = 0; i < 600; i++)); do
        grep -aEq "$2" "$work/$1.out" && return 0
        sleep 0.2
    done
    return 1
}
# Откат с KVM на свободной машине — около 0,1 с, на загруженной — секунды:
# задержка с каждой попыткой меньше.
caught=
for pause in 0.5 0.3 0.2 0.1 0.05 0.02 0; do
    out=$(deploy v2 --live) || fail "v2 перед откатом: $out"
    session back
    exec 7>"$work/back.in"
    session confirm
    exec 8>"$work/confirm.in"
    for name in back confirm; do
        answered $name "Type help for commands" || fail "сеанс $name не открылся: $(cat "$work/$name.out")"
    done
    echo "release rollback" >&7
    sleep "$pause"
    echo "release confirm" >&8
    answered confirm "not confirmed: the previous|no trial release is running" ||
        fail "release confirm во время отката: $(tail -5 "$work/confirm.out")"
    # Откат ответил: второе приглашение после первого.
    for ((i = 0; i < 600; i++)); do
        (($(grep -ao "wsos>" "$work/back.out" | wc -l) >= 2)) && break
        sleep 0.2
    done
    echo exit >&7
    echo exit >&8
    exec 7>&- 8>&-
    grep -aq "not confirmed: the previous release is being started again" "$work/confirm.out" && caught=1
    [[ $(get /) == slow ]] || fail "после отката через $pause с не slow: $(get / || true); $(tail -5 "$work/back.out")"
    [[ -n $caught ]] && break
done
[[ -n $caught ]] || fail "release confirm каждый раз опаздывал к откату: $(tail -5 "$work/confirm.out")"
[[ $(get /) == slow ]] || fail "после отката не slow: $(get / || true)"
out=$(console release confirm </dev/null) && fail "откаченный выпуск подтверждён: $out"
out=$(console reboot </dev/null) || true
for ((i = 0; i < 30; i++)); do kill -0 $qemu 2>/dev/null || break; sleep 1; done
boot
[[ $(get /) == slow ]] || fail "после отката и перезагрузки не slow: $(get / || true)"
echo "ok   release confirm во время отката не делает откаченный выпуск действующим"

log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
cat "$log".boot* "$log" >"$work/all.log"
no_panic "$work/all.log" || fail "ошибка в логе ядра"
echo "ok   swap"
