#!/usr/bin/env bash
# Новый манифест без перезагрузки (kernel/src/swap.rs, apps.rs: манифест
# поколения) в QEMU: Bun за доменами, instances = 2, том /data.
#   - deploy --live под нагрузкой с другими env, outbound, числом экземпляров,
#     секретом, location с limit_req, новыми программой, доменом и заданием по
#     расписанию: все ответы 200, после — всё новое действует, снятое правило
#     outbound больше не пускает, расширения прав видны в выводе и журнале;
#   - изменение доступа к SSH с консоли ждёт подтверждения — отказ до него;
#   - release rollback под нагрузкой: всё прежнее действует снова, и списки с
#     консоли тоже, нового домена нет, задание больше не запускается;
#   - выпуск, чья программа с новым манифестом не встаёт: прежний манифест
#     остаётся в работе;
#   - порт программы нового выпуска, занятый прежним через bind без listen,
#     запуску не мешает;
#   - база (listen, replace = "stop-first"): не изменилась — подмена её не
#     трогает; изменилась — прежняя останавливается до новой, запросы ждут;
#     терминатор TLS из прежнего выпуска остаётся, и его конца не ждут;
#   - то, что читается только при загрузке, — отказ с причинами;
#   - секрет, которого в работающем манифесте нет: значение принимается, пока
#     выпуск записан и не включён, и программа стартует уже с ним;
#   - после подтверждения и перезагрузки — тот же новый манифест.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip manifest-live: нет $BUN"; exit 0; }
tls_bin=$(tools/tls-rs.sh) || { (($? == 3)) || { echo "FAIL manifest-live: userland/tls-rs не собирается"; exit 1; }; echo "skip manifest-live: зависимости tls-rs не в кэше cargo"; exit 0; }
rootfs=$(BUN=$BUN TLS_BIN=$tls_bin tools/bun-rootfs.sh)
# Лимиты на адрес — и для шлюза NAT, с чьего адреса приходит curl.
export WSOS_TRUST_GATEWAY=0
export HOST_PORT=${HOST_PORT:-18380}
source tools/env.sh
source tools/qemu-server.sh

work=out/test-manifest-live
keys=$work/ssh
secrets=$work/secrets
rm -rf "$work"
mkdir -p "$keys" "$secrets/release" "$secrets/audit" "$secrets/tls" "$secrets/program/web" "$work/app"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=a.test \
    -addext subjectAltName=DNS:a.test -keyout "$secrets/tls/key.pem" -out "$secrets/tls/cert.pem" 2>/dev/null
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
python3 -c 'import secrets; print(secrets.token_hex(32))' >"$secrets/audit/key"
printf 'value-of-the-secret' >"$secrets/program/web/token"
ssh-keygen -q -t ed25519 -N "" -C release -f "$work/release"
cp "$work/release.pub" "$secrets/release/ed25519.pub"
truncate -s 160M "$work/data.img"
truncate -s 400M "$work/releases.img"

cat >"$work/app/app.js" <<'EOF'
import { createHash } from "crypto";
import { existsSync, readFileSync } from "fs";
import net from "net";
import { dlopen, ptr } from "bun:ffi";
// Держит порт bind-ом без listen: в Bun такого вызова нет.
const hold = (port) => {
  const { symbols: c } = dlopen("/lib/ld-musl-x86_64.so.1", {
    socket: { args: ["i32", "i32", "i32"], returns: "i32" },
    bind: { args: ["i32", "ptr", "u32"], returns: "i32" },
  });
  const addr = new Uint8Array(16);
  addr.set([2, 0, port >> 8, port & 255]);
  return c.bind(c.socket(2, 1, 0), ptr(addr), 16);
};
const dial = (port) => new Promise((done) => {
  const s = net.connect({ host: "10.0.2.2", port });
  s.on("connect", () => { s.destroy(); done("open"); });
  s.on("error", (e) => done(e.code === "EACCES" ? "denied" : "open"));
});
if (process.env.BROKEN) process.exit(1);
Bun.serve({
  port: Number(process.env.PORT ?? 3000),
  async fetch(req) {
    const u = new URL(req.url);
    if (u.pathname === "/kv") return fetch("http://127.0.0.1:7000/");
    if (u.pathname === "/hold") return new Response(String(hold(Number(u.searchParams.get("port")))));
    if (u.pathname === "/dial") return new Response(await dial(Number(u.searchParams.get("port"))));
    if (u.pathname === "/info") {
      const token = process.env.TOKEN;
      return Response.json({
        app: process.env.APP, greeting: process.env.GREETING,
        token: token ? createHash("sha256").update(token).digest("hex").slice(0, 8) : null,
        late: process.env.LATE?.length ?? 0,
        ticks: existsSync("/data/ticks") ? readFileSync("/data/ticks", "utf8").length : 0,
      });
    }
    return new Response("ok");
  },
});
EOF
cat >"$work/app/tick.js" <<'EOF'
import { appendFileSync } from "fs";
appendFileSync("/data/ticks", "x");
EOF

head_toml='volume = true
audit = true
gateway_rate_per_ip = 1000000
gateway_burst_per_ip = 2000000
gateway_conns_per_ip = 64

[program.tls]
command = ["/bin/wsos-tls"]
profile = "tls"
tls = true
'
# «База»: отвечает номером запуска.
kv='
[program.kv]
command = ["/bin/bun", "-e", "const id = String(Date.now()); Bun.serve({ port: 7000, hostname: \"127.0.0.1\", fetch: () => new Response(id) })"]
profile = "bun"
listen = ["7000"]
memory_mib = 300

# Запрещённые соединения делает сама проверка: бан её адреса не нужен.
[signal.breach]
hard_at = 0
'
cat >"$work/a.toml" <<EOF
$head_toml
[program.web]
command = ["/bin/bun", "/app/app.js"]
profile = "bun"
port = 3000
instances = 2
memory_mib = 400
env = ["APP=web", "GREETING=one"]
outbound = ["10.0.2.2:5000", "127.0.0.1:7000"]
$kv

[server.main]
server_name = ["a.test"]
proxy_pass = "web"
ssl_certificate = "off"
EOF
cat >"$work/b.toml" <<EOF
$head_toml
[program.api]
command = ["/bin/bun", "/app/app.js"]
profile = "bun"
port = 4000
memory_mib = 300
env = ["APP=api"]

[program.web]
command = ["/bin/bun", "/app/app.js"]
profile = "bun"
port = 3000
instances = 3
memory_mib = 300
env = ["APP=web", "GREETING=two"]
outbound = ["10.0.2.2:5001", "127.0.0.1:7000"]
secrets = ["token"]
secret_env = ["TOKEN=token"]
$kv
[job.tick]
command = ["/bin/bun", "/app/tick.js"]
profile = "bun"
data = "web"
schedule = "* * * * *"

[server.main]
server_name = ["a.test"]
proxy_pass = "web"
ssl_certificate = "off"

[location.slow]
server = "main"
path = "/limited"
limit_req = "rate=1r/m burst=1 nodelay"

[server.api]
server_name = ["b.test"]
proxy_pass = "api"
ssl_certificate = "off"
EOF
sed 's/GREETING=two"/GREETING=three", "BROKEN=1"/' "$work/b.toml" >"$work/broken.toml"
python3 -c 'import re,sys; print(re.sub(r"(command = \[\")/bin/bun", r"\1/bin/no-such-program", sys.stdin.read(), count=1))' <"$work/b.toml" >"$work/absent.toml"
sed 's/^listen = \["7000"\]/&\nenv = ["KV=2"]/' "$work/b.toml" >"$work/kv.toml"
sed 's/^secrets = \["token"\]/secrets = ["token", "late"]/; s/^secret_env = \["TOKEN=token"\]/secret_env = ["TOKEN=token", "LATE=late"]/' "$work/b.toml" >"$work/late.toml"
sed 's/^volume = true$/volume = true\ncache_mib = 3\nlog_mib = 5/' "$work/b.toml" >"$work/boot.toml"
{ read -r base; read -r layer; } < <(tools/rootfs-layers.sh "$rootfs" "$work/app")

export ROOTFS=$layer BASE=$base SECRETS=$secrets MANIFEST=$work/a.toml MEMORY=3G CPU=max SMP=2 TIMEOUT=600 APP_PORT=80 \
    DATA_DISK=$work/data.img RELEASE_DISK=$work/releases.img
trap 'rm -rf "$keys"; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
app_url=http://127.0.0.1:$((HOST_PORT + 2))
ssh_opts=(-F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
    -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client")
console() { timeout 300 ssh "${ssh_opts[@]}" wsos@127.0.0.1 "$@"; }
slow=1
[[ ${WSOS_QEMU_ACCEL:-auto} != tcg && -w /dev/kvm ]] || slow=${WSOS_TEST_SLOW:-8}
export WSOS_GATEWAY_DRAIN_HOLD_MS=$((30000 * slow)) LOAD_TIMEOUT_S=$((60 * slow))
deploy() { # deploy МАНИФЕСТ [ключи]
    local m=$1
    shift
    WSOS_SSH_KEY=$keys/client WSOS_SSH_PORT=$((HOST_PORT + 1)) WSOS_SSH_INSECURE=1 WSOS_RELEASE_KEY=$work/release \
        tools/wsos deploy wsos@127.0.0.1 --untested --manifest "$work/$m.toml" --base "$base" --app "$work/app" "$@" 2>&1
}
get() { curl --silent --fail --max-time 20 -H "Host: ${2:-a.test}" "$app_url$1"; }
code() { curl --silent --output /dev/null --write-out '%{http_code}' --max-time 20 -H "Host: ${2:-a.test}" "$app_url$1"; }
info() { get /info "${2:-a.test}" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"; }
boot() {
    if [[ -n ${qemu:-} ]]; then
        kill $qemu 2>/dev/null || true
        wait $qemu 2>/dev/null || true
        cp "$log" "$log.boot1"
    fi
    start_server manifest-live
    for ((i = 0; i < 120 * slow; i++)); do
        get / >/dev/null && break
        sleep 1
    done
}
# Запросы в 6 потоков, пока идёт команда; RESULT — коды ответов.
under_load() {
    python3 -I - "$app_url" "$@" <<'EOF'
import collections, os, subprocess, sys, threading, time, urllib.request, urllib.error
app, cmd = sys.argv[1], sys.argv[2:]
codes = collections.Counter()
stop = threading.Event()
def run():
    while not stop.is_set():
        try:
            req = urllib.request.Request(app + "/", headers={"Host": "a.test"})
            with urllib.request.urlopen(req, timeout=float(os.environ["LOAD_TIMEOUT_S"])) as r:
                codes[r.status] += 1
        except urllib.error.HTTPError as e:
            codes[e.code] += 1
        except Exception as e:
            codes[type(e).__name__] += 1
threads = [threading.Thread(target=run) for _ in range(6)]
for t in threads: t.start()
time.sleep(1)
out = subprocess.run(cmd, capture_output=True, text=True, stdin=subprocess.DEVNULL)
time.sleep(1)
stop.set()
for t in threads: t.join()
print(out.stdout + out.stderr)
print(f"RESULT rc {out.returncode} codes {dict(codes)}")
EOF
}
only_200() { grep -Eq "^RESULT rc 0 codes \{200: [0-9]+\}$" <<<"$1"; }

old_manifest() { # чем отвечает манифест a
    [[ $(info greeting) == one ]] || fail "$1: GREETING: $(get /info || true)"
    [[ $(info token) == None ]] || fail "$1: секрет без объявления"
    [[ $(get "/dial?port=5000") == open ]] || fail "$1: outbound 5000 закрыт"
    [[ $(get "/dial?port=5001") == denied ]] || fail "$1: outbound 5001 открыт"
    [[ $(code / b.test) == 421 ]] || fail "$1: b.test: $(code / b.test)"
    for _ in 1 2 3; do
        [[ $(code /limited) == 200 ]] || fail "$1: limit_req нового манифеста действует"
    done
}
new_manifest() { # чем отвечает манифест b
    [[ $(info greeting) == two ]] || fail "$1: GREETING: $(get /info || true)"
    [[ $(info token) == "$(printf 'value-of-the-secret' | sha256sum | head -c 8)" ]] || fail "$1: секрет: $(get /info)"
    [[ $(get "/dial?port=5001") == open ]] || fail "$1: outbound 5001 закрыт"
    [[ $(get "/dial?port=5000") == denied ]] || fail "$1: снятый outbound 5000 открыт"
    [[ $(info app b.test) == api ]] || fail "$1: b.test: $(get /info b.test || true)"
    local codes
    codes="$(code /limited) $(code /limited) $(code /limited)"
    [[ $codes == *429 ]] || fail "$1: limit_req: $codes"
}

boot
old_manifest "образ"
kv=$(get /kv) || fail "kv не отвечает"
out=$(console allow ssh add 10.0.2.0/24 </dev/null) || fail "allow ssh: $out"
out=$(deploy b --live) && fail "манифест сменён при неподтверждённом доступе SSH: $out"
console rules confirm </dev/null >/dev/null || fail "rules confirm"
console release cancel </dev/null >/dev/null || true
echo "ok   изменение доступа к SSH ждёт подтверждения — манифест не меняется"

# Прежний выпуск занял порт программы нового: запуску это не мешает.
[[ $(get "/hold?port=4000") == 0 ]] || fail "порт 4000 не занят: $(get "/hold?port=4000" || true)"
[[ $(get "/hold?port=4000") == -1 ]] || fail "порт 4000 занят дважды в одном выпуске"

export work keys base HOST_PORT
export -f deploy
# Состав выпуска меняется вместе с ним и без перезагрузки.
mkdir -p "$work/app/node_modules/live-check"
echo '{"name":"live-check","version":"2.0.0"}' >"$work/app/node_modules/live-check/package.json"
out=$(under_load bash -c 'deploy b --live')
grep -q "release [0-9a-f]* is live" <<<"$out" || fail "deploy b: $out"
only_200 "$out" || fail "под нагрузкой не все ответы 200: $(grep '^RESULT' <<<"$out")"
grep -q "+ program api" <<<"$out" || fail "в выводе нет новой программы: $out"
new_manifest "после подмены"
[[ $(get /kv) == "$kv" ]] || fail "неизменённая база перезапущена"
wait_log "swap: kv: not changed, keeps running" $((30 * slow)) || fail "нет строки о базе"
[[ $(console ps </dev/null | grep -c 'web\.[012]') == 3 ]] || fail "не три экземпляра: $(console ps </dev/null)"
log_has "audit: .*live with another manifest: .*program api" || fail "в журнале нет расширения прав"
out=$(console release manifest </dev/null)
grep -q "GREETING=two" <<<"$out" || fail "release manifest: $out"
out=$(console release components </dev/null)
grep -qx "app npm live-check 2.0.0" <<<"$out" && grep -q "^base npm bun " <<<"$out" || fail "release components: $out"
echo "ok   новый манифест под нагрузкой: $(grep '^RESULT' <<<"$(under_load true)")"

for ((i = 0; i < 90 * slow; i++)); do
    (($(info ticks) > 0)) && break
    sleep 1
done
(($(info ticks) > 0)) || fail "задание по расписанию не запускалось"
echo "ok   задание нового манифеста идёт по расписанию"

out=$(under_load timeout 300 ssh "${ssh_opts[@]}" wsos@127.0.0.1 release rollback)
grep -q "back to the previous release without a reboot" <<<"$out" || fail "rollback: $out"
only_200 "$out" || fail "откат: не все ответы 200: $(grep '^RESULT' <<<"$out")"
old_manifest "после отката"
out=$(console rules </dev/null)
grep -q "allow ssh  *10.0.2.0/24" <<<"$out" || fail "список SSH с консоли не вернулся: $out"
ticks=$(info ticks)
sleep 75
[[ $(info ticks) == "$ticks" ]] || fail "расписание снятого манифеста действует"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
[[ $(get /kv) == "$kv" ]] || fail "откат перезапустил неизменённую базу"
echo "ok   откат под нагрузкой: прежние права, домены, списки и расписания"

out=$(under_load bash -c 'deploy kv --live')
grep -q "is live after replacing kv in place (requests held" <<<"$out" || fail "deploy kv: $out"
log_has "user: tls\[" || fail "терминатор TLS не запущен"
stopped=$(sed -n 's/.*previous stopped in \([0-9]*\) ms.*/\1/p' <<<"$out")
# Дольше 10 с — ждали процесса, который подмена и не останавливает.
((stopped < 10000)) || fail "остановка прежнего выпуска: $stopped мс"
only_200 "$out" || fail "замена базы: не все ответы 200: $(grep '^RESULT' <<<"$out")"
new_manifest "после замены базы"
kv2=$(get /kv) || fail "новая база не отвечает"
[[ $kv2 != "$kv" ]] || fail "изменённая база не перезапущена"
out=$(under_load timeout 300 ssh "${ssh_opts[@]}" wsos@127.0.0.1 release rollback)
grep -q "back to the previous release without a reboot (requests held" <<<"$out" || fail "rollback kv: $out"
only_200 "$out" || fail "откат базы: не все ответы 200: $(grep '^RESULT' <<<"$out")"
old_manifest "после отката базы"
[[ $(get /kv) =~ ^[0-9]+$ && $(get /kv) != "$kv2" ]] || fail "откат базы: $(get /kv)"
echo "ok   база: без изменений не тронута, изменённая заменена на месте под нагрузкой (остановка $stopped мс), откат тоже"

out=$(deploy broken --live --exclusive) && fail "выпуск с падающей программой подменён: $out"
grep -q -- "--exclusive had no effect" <<<"$out" || fail "--exclusive без заданий before промолчал: $out"
grep -q "the release is cancelled" <<<"$out" || fail "broken: $out"
grep -q "(exited with code 1; its output: ssh HOST log)" <<<"$out" || fail "broken: причина не названа: $out"
old_manifest "после неудачной подмены"
echo "ok   программа нового манифеста не встала: прежний манифест в работе"

out=$(deploy absent --live) && fail "выпуск без файла команды подменён: $out"
grep -q "command /bin/no-such-program is not in the image: the release is cancelled" <<<"$out" || fail "absent: $out"
old_manifest "после выпуска без файла команды"
echo "ok   команды нет в выпуске: отказ до остановки прежнего"

out=$(deploy boot --live) && fail "cache_mib и log_mib сменены на ходу: $out"
grep -q "applies only with a reboot.*cache_mib changed; log_mib changed" <<<"$out" || fail "boot: $out"
console release cancel </dev/null >/dev/null || true
old_manifest "после отказа"
echo "ok   настройки загрузки: отказ с причинами"

out=$(console secret set web late <<<"late-value") && fail "секрет без объявления принят: $out"
grep -q "web does not declare secret late in the manifest" <<<"$out" && ! grep -q "stored release" <<<"$out" || fail "секрет без объявления: $out"
out=$(deploy late --no-reboot) || fail "deploy late --no-reboot: $out"
out=$(console secret set web other <<<"x") && fail "секрет, которого нет и в записанном выпуске, принят: $out"
out=$(console secret set web late <<<"late-value") || fail "секрет записанного выпуска: $out"
grep -q "for the stored release: ssh HOST release live" <<<"$out" || fail "секрет записанного выпуска: $out"
old_manifest "пока новый секрет ждёт выпуска"
out=$(console release live </dev/null) || fail "release live: $out"
new_manifest "после выпуска с новым секретом"
[[ $(info late) == 10 ]] || fail "программа запущена без нового секрета: $(get /info)"
out=$(console release rollback </dev/null) || fail "rollback late: $out"
old_manifest "после отката выпуска с новым секретом"
echo "ok   новый секрет передан до release live, перезагрузка не нужна"

out=$(deploy b --live) || fail "второй раз b: $out"
console release confirm </dev/null >/dev/null || fail "release confirm"
wait_log "generation .* freed" $((30 * slow)) || fail "прежнее поколение не освобождено"
new_manifest "после подтверждения"
out=$(console reboot </dev/null) || true
for ((i = 0; i < 30 * slow; i++)); do kill -0 $qemu 2>/dev/null || break; sleep 1; done
boot
# boot ждёт web, а к закрытому порту api входная точка отвечает 502.
wait_log "listening on port 4000 " $((120 * slow)) || fail "api не слушает порт: $(grep -a 'apps:' "$log" | tail -4)"
new_manifest "после перезагрузки"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
grep -aq "EXCEPTION\|panicked" <<<"$(cat "$log.boot1" "$log")" && fail "ошибка в логе ядра"
echo "ok   после перезагрузки — тот же манифест"
echo "ok   manifest-live"
