#!/usr/bin/env bash
# Новый порт входной точки на работающей машине (`wsos deploy --live`) в QEMU.
# Процесс HTTP запущен, когда порт был один, и получил пределы на один порт;
# с новым портом они растут без перезапуска процесса.
#   - после подмены по 110 соединений keep-alive на каждый порт живут рядом, и
#     по 80 запросов сразу к каждой программе отвечают 200. Больше 3/4 из 160
#     мест порта занимать нельзя: молчащие тогда закрываются через 1 с;
#   - процесс HTTP тот же самый.
#   tools/test-live-port.sh
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip live-port: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
source tools/env.sh
export HOST_PORT=${HOST_PORT:-18940} WSOS_RESTART=1 WSOS_GATEWAY_CONNS=160 WSOS_GATEWAY_PER_IP=400
# Без KVM подмена — минуты: ядро считает SHA-256 базы.
slow=1
[[ ${WSOS_QEMU_ACCEL:-auto} != tcg && -w /dev/kvm ]] || slow=8
source tools/qemu-server.sh

work=out/test-live-port
keys=$work/ssh
secrets=$work/secrets
rm -rf "$work"
mkdir -p "$keys" "$secrets/release" "$secrets/audit" "$work/app"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
python3 -c 'import secrets; print(secrets.token_hex(32))' >"$secrets/audit/key"
ssh-keygen -q -t ed25519 -N "" -C release -f "$work/release"
cp "$work/release.pub" "$secrets/release/ed25519.pub"
truncate -s 160M "$work/data.img"
truncate -s 400M "$work/releases.img"
cp userland/js/doors.js "$work/app/"
{
    printf '%s\n' "volume = true" "audit = true" "" "[program.one]" \
        'command = ["/bin/bun", "/app/doors.js"]' 'profile = "bun"' "port = 3000"
} >"$work/one.toml"
{
    cat "$work/one.toml"
    printf '%s\n' "" "[program.two]" 'command = ["/bin/bun", "/app/doors.js"]' 'profile = "bun"' "port = 3001"
} >"$work/two.toml"
{ read -r base; read -r layer; } < <(tools/rootfs-layers.sh "$rootfs" "$work/app")
export ROOTFS=$layer BASE=$base SECRETS=$secrets MANIFEST=$work/one.toml MEMORY=2G CPU=max TIMEOUT=$((900 * slow)) \
    PROFILE=${PROFILE:-release} APP_PORT=3000 TLS_PORT=3001 DATA_DISK=$work/data.img RELEASE_DISK=$work/releases.img
trap 'rm -rf "$keys"; kill $qemu 2>/dev/null; wait $qemu 2>/dev/null || true' EXIT
start_server live-port
one=$((HOST_PORT + 2)) two=$((HOST_PORT + 3))
answers() { # answers ПОРТ СЕКУНД
    local end=$((SECONDS + $2))
    while ((SECONDS < end)); do
        curl -sf -o /dev/null --max-time 3 "http://127.0.0.1:$1/" && return 0
        sleep 1
    done
    return 1
}
answers $one $((100 * slow)) || fail "программа one не отвечает"
answers $two 1 && fail "порт 3001 открыт до выпуска"
metric() { curl -sf --max-time 10 "$url/metrics" | awk -v n="$1" '$1 == n { print $2 }'; }
starts=$(metric gw_http_starts)
out=$(WSOS_SSH_PORT=$((HOST_PORT + 1)) WSOS_SSH_KEY=$keys/client WSOS_SSH_INSECURE=1 WSOS_RELEASE_KEY=$work/release \
    tools/wsos deploy wsos@127.0.0.1 --untested --manifest "$work/two.toml" --base "$base" --app "$work/app" --live 2>&1) || fail "deploy --live: $out"
grep -q "release [0-9a-f]* is live" <<<"$out" || fail "deploy --live: $out"
answers $two $((30 * slow)) || fail "порт нового выпуска не отвечает"
# Сами пределы: запаса одного порта хватило бы и на нагрузку ниже. Дескрипторов —
# по два на место и ещё 1024, кучи — 256 КиБ и по два на место.
raised="wsos:http: limits raised: [0-9]* MiB, 896 KiB of kernel heap, 1664 descriptors instead of 1344"
for ((i = 0; i < 30 * slow; i++)); do grep -aq "$raised" "$log" && break; sleep 1; done
grep -aq "$raised" "$log" || fail "пределы процесса HTTP не выросли: $(grep -a 'limits raised' "$log" | tail -1)"

python3 -I - "$one" "$two" <<'PY' || fail "порты после подмены"
import collections, http.client, sys, threading, time
ports = int(sys.argv[1]), int(sys.argv[2])
door = threading.Lock()
def connect(c):
    # Проброс порта в QEMU держит в очереди одно соединение.
    with door:
        c.connect()
        time.sleep(0.01)
def ask(c, path):
    c.auto_open = 0
    try:
        c.request("GET", path)
        r = c.getresponse()
        r.read()
        return r.status
    except Exception as e:
        return type(e).__name__
failed = False
def check(what, got, n):
    global failed
    ok = got == {200: n}
    failed |= not ok
    print("ok  " if ok else "FAIL", f"live-port: {what}: {dict(got)}", flush=True)
held = [http.client.HTTPConnection("127.0.0.1", p, timeout=60) for p in ports for _ in range(110)]
def first(c): # запрос — сразу: молчащее без запроса живёт 5 с
    connect(c)
    return ask(c, "/")
check("220 соединений двух портов", collections.Counter(map(first, held)), 220)
time.sleep(3)
got = []
work = [c for p in range(2) for c in held[p * 110 : p * 110 + 80]]
threads = [threading.Thread(target=lambda i=i, c=c: got.append(ask(c, f"/slow?ms=1000&n={i}"))) for i, c in enumerate(work)]
[t.start() for t in threads]
[t.join() for t in threads]
check("по 80 запросов сразу к каждой программе", collections.Counter(got), 160)
rest = [c for p in range(2) for c in held[p * 110 + 80 : p * 110 + 110]]
check("остальные соединения живы", collections.Counter(ask(c, "/") for c in rest), 60)
sys.exit(failed)
PY
[[ $(metric gw_http_starts) == "$starts" ]] || fail "процесс HTTP перезапущен"
log_settled
grep -aq "EXCEPTION\|panicked" "$log" && fail "ошибка в логе ядра"
echo "ok   live-port"
