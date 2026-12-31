#!/usr/bin/env bash
# Карантин программы (kernel/src/quarantine.rs) в QEMU: app (2 экземпляра)
# и сосед, том, задание по расписанию в области app.
#   - quarantine app: открытый WebSocket и исходящее соединение обрываются,
#     входная точка отвечает страницей обслуживания и кэш не отдаёт, сосед
#     отвечает, программа не поднимается (restart, start, расписание);
#   - перезагрузка карантин не снимает, сосед запускается (хотя after = app);
#     файлы в /data целы;
#   - на том же выпуске lift — отказ без --same-release;
#   - выпуск на ходу с карантином проходит, app в нём не запущена; после lift
#     app работает новой версией со своими файлами; после перезагрузки тоже;
#   - карантин и его снятие, пока неудачное задание `before` ждёт повтора, не
#     запускают задание второй раз рядом с первым.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip quarantine: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
source tools/env.sh
source tools/qemu-server.sh

work=out/test-quarantine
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
sink_port=$((HOST_PORT + 5))

app() { # app ВЕРСИЯ → каталог
    local d=$work/app-$1
    mkdir -p "$d"
    cat >"$d/app.js" <<EOF
import fs from "fs";
import net from "net";
const VERSION = "$1";
if (!fs.existsSync("/data/first")) fs.writeFileSync("/data/first", VERSION);
// Соединение наружу держится открытым, пока жив процесс.
if (process.env.WSOS_INSTANCE === "0") net.connect($sink_port, "10.0.2.2").on("error", () => {});
Bun.serve({
  port: Number(process.env.PORT),
  fetch(req, server) {
    const path = new URL(req.url).pathname;
    if (path === "/ws" && server.upgrade(req)) return;
    if (path === "/cached") return new Response(VERSION, { headers: { "Cache-Control": "public, s-maxage=600" } });
    if (path === "/arm") return new Response((fs.writeFileSync("/data/plan", ""), "armed"));
    if (path === "/plan") return new Response(fs.readFileSync("/data/plan", "utf8"));
    if (path === "/first") return new Response(fs.readFileSync("/data/first", "utf8"));
    return new Response(VERSION);
  },
  websocket: { message(ws, m) { ws.send(m); } },
});
console.log("listening: " + VERSION);
EOF
    cat >"$d/near.js" <<EOF
Bun.serve({ port: Number(process.env.PORT), fetch: () => new Response("near $1") });
EOF
    echo 'console.log("tick ran");' >"$d/tick.js"
    # По просьбе (/arm): первый запуск — отказ, второй идёт 15 с.
    cat >"$d/prep.js" <<'EOF'
import fs from "fs";
if (fs.existsSync("/data/plan")) {
  fs.appendFileSync("/data/plan", "x");
  const runs = fs.readFileSync("/data/plan", "utf8").length;
  if (runs === 1) process.exit(1);
  if (runs === 2) await Bun.sleep(15000);
}
EOF
    echo "$d"
}
cat >"$work/m.toml" <<EOF
volume = true
audit = true
cache_mib = 1

[program.app]
command = ["/bin/bun", "/app/app.js"]
profile = "bun"
port = 3000
instances = 2
outbound = ["10.0.2.2:$sink_port"]

[program.near]
command = ["/bin/bun", "/app/near.js"]
profile = "bun"
port = 3010
after = ["app"]

[job.prep]
command = ["/bin/bun", "/app/prep.js"]
profile = "bun"
before = "app"

[job.tick]
command = ["/bin/bun", "/app/tick.js"]
profile = "bun"
schedule = "* * * * *"
data = "app"
EOF
{ read -r base; read -r layer; } < <(tools/rootfs-layers.sh "$rootfs" "$(app v1)")
export ROOTFS=$layer BASE=$base SECRETS=$secrets MANIFEST=$work/m.toml MEMORY=2G CPU=max SMP=2 TIMEOUT=600 \
    APP_PORT=3000 TLS_PORT=3010 DATA_DISK=$work/data.img RELEASE_DISK=$work/releases.img

python3 -I - "$sink_port" "$work/sink" <<'PY' &
import socket, sys, threading
out = open(sys.argv[2], "w", buffering=1)
s = socket.create_server(("127.0.0.1", int(sys.argv[1])))
def hold(c):
    out.write("open\n")
    try:
        while c.recv(4096):
            pass
    except OSError:
        pass
    out.write("closed\n")
while True:
    threading.Thread(target=hold, args=(s.accept()[0],), daemon=True).start()
PY
sink=$!
stop() {
    kill "$qemu" 2>/dev/null || true
    wait "$qemu" 2>/dev/null || true
}
app_url=http://127.0.0.1:$((HOST_PORT + 2))
near_url=http://127.0.0.1:$((HOST_PORT + 3))
ssh_opts=(-F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
    -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client")
console() { timeout 300 ssh "${ssh_opts[@]}" wsos@127.0.0.1 "$@" </dev/null; }
get() { curl --silent --max-time 10 "$1" || echo "curl $?"; }
code() { curl --silent --max-time 10 --output /dev/null --write-out '%{http_code}' "$@" || true; }
wait_get() { # адрес, ответ
    for ((i = 0; i < 300; i++)); do
        [[ $(get "$1") == "$2" ]] && return 0
        sleep 1
    done
    fail "$1: «$(get "$1")» вместо «$2»: $(grep -a 'apps:\|quarantine:' "$log" | tail -4)"
}
boot() {
    if [[ -n ${qemu:-} ]]; then
        stop
        cp "$log" "$log.boot1"
    fi
    start_server quarantine
    trap 'rm -rf "$keys"; kill $sink 2>/dev/null || true; stop' EXIT
}
held() { # программа в карантине, сосед отвечает версией $1
    local page
    page=$(get "$app_url/")
    [[ $page == *"under maintenance"*"</html>"* ]] || fail "вместо страницы обслуживания: $page"
    [[ $(code "$app_url/") == 503 && $(code "$app_url/cached") == 503 ]] || fail "код $(code "$app_url/"), /cached $(code "$app_url/cached")"
    [[ $(code --data x "$app_url/") == 503 && $(code --head "$app_url/") == 503 ]] || fail "POST или HEAD: не 503"
    [[ $(get "$near_url/") == "near $1" ]] || fail "сосед: $(get "$near_url/")"
    [[ $(metric programs_quarantined) == 1 ]] || fail "programs_quarantined $(metric programs_quarantined)"
    console ps >"$work/ps"
    grep -q "app.*quarantine" "$work/ps" || fail "ps: $(cat "$work/ps")"
    grep -qE "^ *[0-9]+ app" "$work/ps" && fail "процесс app жив: $(cat "$work/ps")"
    [[ $(code "$app_url/.wsos/healthz") == 200 ]] || fail "healthz $(code "$app_url/.wsos/healthz"): $(console boot)"
}

boot
wait_get "$app_url/" v1
wait_get "$near_url/" "near v1"
[[ $(get "$app_url/cached") == v1 && $(get "$app_url/cached") == v1 ]] || fail "/cached"
grep -q open "$work/sink" || fail "app не соединилась наружу"
python3 -I - "$((HOST_PORT + 2))" >"$work/ws" <<'PY' &
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=120)
s.sendall(b"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
          b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
print(s.recv(4096).split(b"\r\n")[0].decode(), flush=True)
try:
    while s.recv(4096):
        pass
    print("closed", flush=True)
except TimeoutError:
    print("timeout", flush=True)
except OSError:
    print("closed", flush=True)
PY
ws=$!
for ((i = 0; i < 30; i++)); do [[ -s $work/ws ]] && break; sleep 1; done
grep -q " 101 " "$work/ws" || fail "WebSocket: $(cat "$work/ws")"
out=$(console quarantine app) || fail "quarantine: $out"
# Третий — задание tick, если карантин застал его за работой.
[[ $out == *": "[23]" processes killed"*"saved on the data volume"* ]] || fail "quarantine: $out"
wait $ws
grep -q closed "$work/ws" || fail "WebSocket не оборван: $(cat "$work/ws")"
sleep 2
grep -q closed "$work/sink" || fail "исходящее соединение не закрыто"
held v1
console restart app >"$work/out" && fail "restart: $(cat "$work/out")"
grep -q quarantine "$work/out" || fail "restart: $(cat "$work/out")"
console start app >"$work/out" && fail "start: $(cat "$work/out")"
console quarantine nosuch >"$work/out" && fail "quarantine nosuch: $(cat "$work/out")"
for ((i = 0; i < 90; i++)); do grep -aq "job tick: in quarantine: skipped" "$log" && break; sleep 1; done
log_has "job tick: in quarantine: skipped" || fail "задание по расписанию не пропущено"
held v1
echo "ok   quarantine: WebSocket и исходящее закрыты, страница обслуживания, сосед отвечает, расписание пропущено"

boot
wait_get "$near_url/" "near v1"
held v1
log_has "app is in quarantine: not started" || fail "нет строки о карантине при загрузке"
console quarantine lift app >"$work/out" && fail "lift на том же выпуске: $(cat "$work/out")"
grep -q "same release" "$work/out" || fail "lift: $(cat "$work/out")"
echo "ok   перезагрузка карантин не сняла, сосед запустился, lift на том же выпуске — отказ"

out=$(WSOS_SSH_KEY=$keys/client WSOS_SSH_PORT=$((HOST_PORT + 1)) WSOS_SSH_INSECURE=1 WSOS_RELEASE_KEY=$work/release \
    tools/wsos deploy wsos@127.0.0.1 --untested --manifest "$work/m.toml" --base "$base" --app "$(app v2)" --live 2>&1) || fail "deploy: $out"
grep -q "release [0-9a-f]* is live" <<<"$out" || fail "deploy --live: $out"
held v2
out=$(console quarantine lift app) || fail "lift: $out"
wait_get "$app_url/" v2
[[ $(get "$app_url/first") == v1 ]] || fail "/data после карантина: $(get "$app_url/first")"
[[ $(get "$app_url/cached") == v2 ]] || fail "кэш отдал прежнее: $(get "$app_url/cached")"
[[ $(console quarantine) == "no programs in quarantine" ]] || fail "quarantine: $(console quarantine)"
console release confirm >/dev/null || fail "release confirm"
echo "ok   выпуск на ходу мимо карантина; после lift — новая версия, /data цела"

boot
wait_get "$app_url/" v2
[[ $(metric programs_quarantined) == 0 ]] || fail "карантин вернулся после перезагрузки"
out=$(console quarantine app) || fail "quarantine: $out"
out=$(console quarantine lift app --same-release) || fail "lift --same-release: $out"
wait_get "$app_url/" v2
[[ $(get "$app_url/arm") == armed ]] || fail "/arm"
again() {
    out=$(console quarantine app) || fail "quarantine: $out"
    out=$(console quarantine lift app --same-release) || fail "lift --same-release: $out"
}
again
for ((i = 0; i < 60; i++)); do log_has "job prep failed with code 1: not started, retry" && break; sleep 0.5; done
log_has "job prep failed with code 1: not started, retry" || fail "задание before не отказало"
again
wait_get "$app_url/" v2
[[ $(get "$app_url/plan") == xx ]] || fail "задание before запущено не дважды: «$(get "$app_url/plan")»"
echo "ok   карантин, пока задание before ждёт повтора: второй раз рядом оно не запускается"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
no_panic "$log" "$log.boot1" || fail "ошибка в логе ядра"
echo "ok   снятие переживает перезагрузку; lift --same-release"
