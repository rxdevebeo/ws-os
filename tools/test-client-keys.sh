#!/usr/bin/env bash
# Отзыв ключа закрытого сайта (ssl_client_keys) выкаткой без перезагрузки, в QEMU.
# У сайта два ключа, у каждого — открытое соединение с запросом раз в секунду, и
# раз в секунду — новое рукопожатие. `wsos deploy --live` убирает один из них:
#   - когда выкатка закончена, отозванный ключ не получает ни одного ответа ни в
#     прежнем соединении, ни в новом, ни с прежней сессией TLS;
#   - у оставшегося ключа и у открытого сайта соединения те же и без ошибок;
#   - откат возвращает ключ.
#   tools/test-client-keys.sh
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip client-keys: нет $BUN"; exit 0; }
tls_bin=$(tools/tls-rs.sh) || { (($? == 3)) || { echo "FAIL client-keys: userland/tls-rs не собирается"; exit 1; }; echo "skip client-keys: зависимости tls-rs не в кэше cargo"; exit 0; }
rootfs=$(BUN=$BUN TLS_BIN=$tls_bin tools/bun-rootfs.sh)
export HOST_PORT=${HOST_PORT:-19980}
source tools/env.sh
source tools/qemu-server.sh
slow=1
[[ ${WSOS_QEMU_ACCEL:-auto} != tcg && -w /dev/kvm ]] || slow=8

work=out/test-client-keys
keys=$work/ssh
secrets=$work/secrets
rm -rf "$work"
mkdir -p "$keys" "$secrets/release" "$secrets/audit" "$secrets/tls" "$work/app"
pair() { # pair ФАЙЛ CN [SAN] — самоподписанный P-256
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=$2" \
        ${3:+-addext "subjectAltName=$3"} -keyout "$1.key" -out "$1.pem" 2>/dev/null
}
sum() { openssl x509 -in "$1.pem" -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -r | cut -d' ' -f1; }
pair "$work/site" open.test DNS:open.test,DNS:vault.test
pair "$work/kept" kept
pair "$work/lost" lost
cp "$work/site.pem" "$secrets/tls/cert.pem"
cp "$work/site.key" "$secrets/tls/key.pem"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
python3 -c 'import secrets; print(secrets.token_hex(32))' >"$secrets/audit/key"
ssh-keygen -q -t ed25519 -N "" -C release -f "$work/release"
cp "$work/release.pub" "$secrets/release/ed25519.pub"
truncate -s 160M "$work/data.img"
truncate -s 400M "$work/releases.img"
echo 'Bun.serve({ port: 3000, fetch: () => new Response("ok") });' >"$work/app/app.js"
manifest() { # manifest КЛЮЧИ
    cat <<TOML
volume = true
audit = true

[program.web]
command = ["/bin/bun", "/app/app.js"]
profile = "bun"
port = 3000

[program.tls]
command = ["/bin/wsos-tls"]
profile = "tls"
tls = true
# Проверка открывает больше четырёх соединений разом с одного адреса.
env = ["MAX_HANDSHAKES_PER_IP=64"]

[server.open]
server_name = ["open.test"]
proxy_pass = "web"

[server.vault]
server_name = ["vault.test"]
proxy_pass = "web"
ssl_client_keys = [$1]
TOML
}
manifest "\"$(sum "$work/kept")\", \"$(sum "$work/lost")\"" >"$work/both.toml"
manifest "\"$(sum "$work/kept")\"" >"$work/one.toml"
{ read -r base; read -r layer; } < <(tools/rootfs-layers.sh "$rootfs" "$work/app")
export ROOTFS=$layer BASE=$base SECRETS=$secrets MANIFEST=$work/both.toml MEMORY=2G CPU=max TIMEOUT=$((600 * slow)) \
    PROFILE=${PROFILE:-release} APP_PORT=80 TLS_PORT=443 DATA_DISK=$work/data.img RELEASE_DISK=$work/releases.img
watch=
trap 'rm -rf "$keys"; kill $watch $qemu 2>/dev/null; wait $watch $qemu 2>/dev/null || true' EXIT
start_server client-keys
tls_port=$((HOST_PORT + 3))
for ((i = 0; i < 100 * slow; i++)); do
    curl --silent --fail --max-time 5 --cacert "$work/site.pem" --resolve "open.test:$tls_port:127.0.0.1" "https://open.test:$tls_port/" >/dev/null && break
    sleep 1
done
((i < 100 * slow)) || fail "открытый сайт не отвечает: $(grep -a 'apps:' "$log" | tail -4)"

# Строка журнала: ВРЕМЯ КТО (kept, lost, open) КАК (held — прежнее соединение,
# new — новое, session — новое с прежней сессией) ИТОГ (код ответа или 0).
cat >"$work/watch.py" <<'PY'
import socket, ssl, sys, threading, time
port, work = int(sys.argv[1]), sys.argv[2]
lock = threading.Lock()
out = open(f"{work}/answers", "w", buffering=1)
def note(at, who, how, got):
    with lock:
        print(f"{at:.3f} {who} {how} {got}", file=out)
def context(who):
    ctx = ssl.create_default_context(cafile=f"{work}/site.pem")
    if who != "open":
        ctx.load_cert_chain(f"{work}/{who}.pem", f"{work}/{who}.key")
    return ctx
def connect(ctx, name, session=None):
    raw = socket.create_connection(("127.0.0.1", port), timeout=60)
    return ctx.wrap_socket(raw, server_hostname=name, session=session)
def ask(s, name):
    s.sendall(f"GET / HTTP/1.1\r\nHost: {name}\r\n\r\n".encode())
    data = b""
    while not data.endswith(b"\r\n\r\nok"):
        part = s.recv(65536)
        if not part:
            return 0
        data += part
        if b" 200 " not in data[:20]:
            return int(data.split()[1])
    return 200
def held(who, name):
    s = connect(context(who), name)
    while True:
        at = time.time()
        try:
            got = ask(s, name)
        except OSError:
            got = 0
        note(at, who, "held", got)
        if got != 200:
            return
        time.sleep(1)
def new(who, name, how):
    ctx, session = context(who), None
    while True:
        at = time.time()
        try:
            with connect(ctx, name, session) as s:
                got = ask(s, name)
                if how == "session" and got == 200 and session is None:
                    session = s.session
        except OSError:
            got = 0
        note(at, who, how, got)
        time.sleep(1)
for who, name in (("kept", "vault.test"), ("lost", "vault.test"), ("open", "open.test")):
    threading.Thread(target=held, args=(who, name), daemon=True).start()
    threading.Thread(target=new, args=(who, name, "new"), daemon=True).start()
threading.Thread(target=new, args=("lost", "vault.test", "session"), daemon=True).start()
time.sleep(86400)
PY
python3 -I "$work/watch.py" "$tls_port" "$work" &
watch=$!
now() { date +%s.%N; }
# tally КТО КАК С ПО — «ответов 200, остальных» среди запросов, начатых в этот срок.
tally() { awk -v w="$1" -v h="$2" -v a="$3" -v b="$4" '$2 == w && $3 == h && $1 > a && $1 < b { $4 == 200 ? ok++ : bad++ } END { print ok + 0, bad + 0 }' "$work/answers"; }
sleep $((5 + 2 * slow))
t0=$(now)
for who in "kept held" "kept new" "lost held" "lost new" "lost session" "open held" "open new"; do
    read -r ok bad < <(tally ${who% *} ${who#* } 0 "$t0")
    ((ok > 0 && bad == 0)) || fail "до выкатки, $who: 200 — $ok, иначе — $bad"
done
echo "ok   до выкатки оба ключа открывают сайт"

out=$(WSOS_SSH_PORT=$((HOST_PORT + 1)) WSOS_SSH_KEY=$keys/client WSOS_SSH_INSECURE=1 WSOS_RELEASE_KEY=$work/release \
    tools/wsos deploy wsos@127.0.0.1 --untested --manifest "$work/one.toml" --base "$base" --app "$work/app" --live 2>&1) || fail "deploy --live: $out"
grep -q "release [0-9a-f]* is live" <<<"$out" || fail "deploy --live: $out"
live=$(now)
sleep $((8 + 2 * slow))
t1=$(now)
last=$(awk '$2 == "lost" && $4 == 200 { t = $1 } END { print t }' "$work/answers")
echo "     последний ответ отозванному ключу — за $(awk -v a="$live" -v b="$last" 'BEGIN { printf "%.1f", a - b }') с до конца выкатки"
for how in new session; do
    read -r ok bad < <(tally lost $how "$live" "$t1")
    ((ok == 0 && bad > 0)) || fail "отозванный ключ, $how: 200 — $ok, отказов — $bad"
done
[[ $(tally lost held "$live" "$t1") == "0 "* ]] || fail "прежнее соединение отозванного ключа отвечает: $(tally lost held "$live" "$t1")"
[[ $(awk '$2 == "lost" && $3 == "held" { r = $4 } END { print r }' "$work/answers") != 200 ]] || fail "прежнее соединение отозванного ключа не закрыто"
for who in "kept held" "kept new" "open held" "open new"; do
    read -r ok bad < <(tally ${who% *} ${who#* } "$t0" "$t1")
    ((ok > 0 && bad == 0)) || fail "за время выкатки, $who: 200 — $ok, иначе — $bad"
done
echo "ok   после выкатки отозванный ключ не открывает сайт, у остальных соединения те же"

timeout 300 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 release rollback </dev/null >"$work/rollback" 2>&1 ||
    fail "rollback: $(cat "$work/rollback")"
back=$(now)
sleep $((8 + 2 * slow))
read -r ok bad < <(tally lost new "$back" "$(now)")
((ok > 0 && bad == 0)) || fail "после отката, ключ: 200 — $ok, иначе — $bad"
read -r ok bad < <(tally kept held "$t1" "$(now)")
((ok > 0 && bad == 0)) || fail "за время отката, соединение оставшегося ключа: 200 — $ok, иначе — $bad"
kill $watch
log_settled
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
echo "ok   откат возвращает ключ"
echo "ok   client-keys"
