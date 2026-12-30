#!/usr/bin/env bash
# Мягкая остановка программ (FAILURES П14, этап 15) в QEMU: Bun
# (userland/js/load.js) за входной точкой, SIGTERM у Bun не обработан —
# не оборвать запросы должно ядро.
#   - restart с консоли при instances = 2 под нагрузкой: экземпляры по
#     одному, все ответы 200, начатые медленные запросы (/work 2 с) доходят;
#   - то же при instances = 1: пока замена поднимается, запросы ждут во
#     входной точке, а не получают 502;
#   - WebSocket: программа при SIGTERM закрывает его кодом 1012, клиент
#     получает кадр и сразу соединяется с новым экземпляром;
#   - reboot с консоли: начатый медленный запрос доходит до перезагрузки,
#     новым командам консоль отказывает.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip stop: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
source tools/env.sh
source tools/qemu-server.sh

work=out/test-stop
keys=$work/ssh
rm -rf "$work"
mkdir -p "$keys"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
export ROOTFS=$rootfs MEMORY=2G CPU=max SMP=2 TIMEOUT=300 APP_PORT=3000
trap 'rm -rf "$keys"; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
app=http://127.0.0.1:$((HOST_PORT + 2))
console() {
    timeout 120 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
wait_log() {
    for ((i = 0; i < $2; i++)); do
        grep -aq "$1" "$log" && return 0
        sleep 1
    done
    return 1
}
manifest() { # manifest ЭКЗЕМПЛЯРОВ
    cat >"$work/m$1.toml" <<EOF
gateway_rate_per_ip = 1000000
gateway_burst_per_ip = 2000000
gateway_conns_per_ip = 64

[program.app]
command = ["/bin/bun", "/app/load.js"]
profile = "bun"
port = 3000
instances = $1
stop_timeout_s = 15
EOF
    echo "$work/m$1.toml"
}
boot() { # boot ЭКЗЕМПЛЯРОВ
    if [[ -n ${qemu:-} ]]; then
        kill $qemu 2>/dev/null || true
        wait $qemu 2>/dev/null || true
    fi
    MANIFEST=$(manifest "$1") start_server stop
    for ((i = 0; i < 120; i++)); do
        curl --silent --fail --max-time 5 "$app/" >/dev/null && break
        sleep 1
    done
    wait_log "user: app[.0-9]*\[[0-9]*\]: listening:" 60 || fail "программа не слушает"
}

# Нагрузка во время restart: 8 потоков коротких запросов и медленные /work
# 2 с, начатые перед restart. Печатает сводку кодов.
load_during_restart() { # load_during_restart МЕТКА
    python3 -I - "$app" "$((HOST_PORT + 1))" "$keys/client" "$log" <<'EOF'
import collections, subprocess, sys, threading, time, urllib.request, urllib.error
app, ssh_port, key, log = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
codes = collections.Counter()
slow = collections.Counter()
stop = threading.Event()
def get(path, timeout):
    try:
        with urllib.request.urlopen(app + path, timeout=timeout) as r:
            r.read()
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception as e:
        return type(e).__name__
def short():
    while not stop.is_set():
        codes[get("/", 40)] += 1
def slow_one():
    slow[get("/work?ms=2000", 40)] += 1
threads = [threading.Thread(target=short) for _ in range(8)]
for t in threads: t.start()
time.sleep(1)
slows = [threading.Thread(target=slow_one) for _ in range(4)]
for t in slows: t.start()
time.sleep(0.3)
def console(command):
    return subprocess.run(["timeout", "60", "ssh", "-F", "/dev/null", "-p", ssh_port, "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
        "-i", key, "wsos@127.0.0.1", command], capture_output=True, text=True, errors="replace", stdin=subprocess.DEVNULL)
out = console("restart app")
assert "restarting" in out.stdout, out.stdout + out.stderr
# Под нагрузкой ядро пропускает строки в медленном порту («dropped N lines»), в
# его логе они есть: оттуда они и дописываются в файл, где их ищет тест.
deadline = time.time() + 90
asked = time.time()
done = False
while time.time() < deadline and not done:
    time.sleep(0.2)
    done = "restart app: done" in open(log, errors="replace").read()
    if not done and time.time() - asked > 10:
        kernel = console("log 5000").stdout
        asked = time.time()
        if "restart app: done" in kernel:
            done = True
            with open(log + ".kernel", "w") as f:
                f.write(kernel)
time.sleep(1)
stop.set()
for t in threads + slows: t.join()
print(f"short {dict(codes)} slow {dict(slow)} done {done}")
EOF
}

# Выпуск сменился между допуском запроса и каналом к программе
# (/test/stale-release, тестовая сборка): запрос числится за тем, к которому
# ведёт канал, и канал достаётся следующему запросу.
changed_release() {
    local before line
    sleep 5 # свободные каналы прежних запросов закрыты
    before=$(metric gw_upstream_reused)
    python3 -I - "$((HOST_PORT + 2))" <<'EOF' || fail "запрос при смене выпуска"
import http.client, sys
c = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=30)
for path in ("/test/stale-release", "/"):
    c.request("GET", path)
    c.getresponse().read()
EOF
    log_has "test: the request counts with release" || fail "запрос при смене выпуска: нет строки в логе"
    line=$(grep -a "test: the request counts with release" "$log" | tr -d '\r' | tail -1)
    [[ $line =~ release\ ([0-9]+),\ its\ channel\ leads\ to\ ([0-9]+) && ${BASH_REMATCH[1]} == "${BASH_REMATCH[2]}" ]] ||
        fail "запрос числится не за тем выпуском: $line"
    (($(metric gw_upstream_reused) == before + 1)) || fail "канал не достался следующему запросу"
    echo "ok   выпуск сменился после допуска: запрос и канал — у нынешнего"
}

for n in 2 1; do
    rm -f out/test-stop.log.kernel out/test-stop.log.full
    boot "$n"
    [[ $n != 1 ]] || changed_release
    old=$(grep -ac "user: app[.0-9]*\[[0-9]*\]: listening:" "$log")
    out=$(load_during_restart) || fail "instances=$n: нагрузка: $out"
    grep -q "done True" <<<"$out" || fail "instances=$n: restart не закончился: $out $(grep -a 'apps:' "$log" | tail -3)"
    grep -Eq "short \{200: [0-9]+\} slow \{200: 4\}" <<<"$out" || fail "instances=$n: не все ответы 200: $out"
    # Строк, дошедших не до порта, а до лога ядра.
    [[ ! -e $log.kernel ]] || mv "$log.kernel" "$log.full"
    seen=$log
    [[ ! -e $log.full ]] || seen=$log.full
    new=$(grep -ac "user: app[.0-9]*\[[0-9]*\]: listening:" "$seen")
    ((new >= old + n)) || fail "instances=$n: экземпляры не перезапущены ($old -> $new)"
    grep -aq "restart app.*: exited on SIGTERM" "$seen" || log_has "restart app.*: exited on SIGTERM" || fail "instances=$n: нет выхода по SIGTERM: $(grep -a 'restart app' "$log")"
    echo "ok   restart при instances=$n под нагрузкой: $out"
done

# WebSocket при перезапуске: прощальный кадр программы доходит до клиента.
python3 -I - "$((HOST_PORT + 2))" "$work" <<'PY' &
import os, socket, struct, sys, time
port, work = int(sys.argv[1]), sys.argv[2]
def join():
    s = socket.create_connection(("127.0.0.1", port), timeout=120)
    s.sendall(b"GET /ws?bye HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
              b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
    data = b""
    while b"hello" not in data:
        part = s.recv(4096)
        if not part:
            return None, data
        data += part
    return s, data
s, data = join()
open(work + "/ws-open", "w").close()
rest = data.partition(b"hello")[2]
while part := s.recv(4096):
    rest += part
    if rest[:1] == b"\x88" and len(rest) >= 4:
        break
code = struct.unpack(">H", rest[2:4])[0] if rest[:1] == b"\x88" and len(rest) >= 4 else None
t0 = time.monotonic()
again = None
while again is None and time.monotonic() - t0 < 60:
    try:
        again, _ = join()
    except OSError:
        pass
    if again is None:
        time.sleep(0.2)
open(work + "/ws-result", "w").write(f"{code} {'joined' if again else 'lost'}")
PY
ws=$!
for ((i = 0; i < 60; i++)); do [[ -e $work/ws-open ]] && break; sleep 0.5; done
out=$(console restart app) || fail "restart app: $out"
wait $ws || fail "клиент WebSocket"
[[ $(cat "$work/ws-result") == "1012 joined" ]] || fail "WebSocket при перезапуске: $(cat "$work/ws-result")"
echo "ok   WebSocket: код 1012 при SIGTERM, клиент соединился с новым экземпляром"

# reboot: начатый медленный запрос доходит, программы остановлены до сброса.
curl --silent --max-time 30 --write-out '%{http_code}' "$app/work?ms=8000" >"$work/slow.out" &
slow_pid=$!
sleep 0.5
console reboot >/dev/null || true
# Машина ещё останавливается: менять что-либо поздно, смотреть можно.
code=0
out=$(console release) || code=$?
[[ $code == 5 && $out == *"the machine is restarting"* ]] || fail "release после reboot: $code $out"
console ps >/dev/null || fail "ps после reboot"
wait $slow_pid || true
grep -q "work 8000 ms" "$work/slow.out" || fail "reboot оборвал начатый запрос: $(cat "$work/slow.out")"
wait_log "apps: programs stopped in" 30 || fail "reboot без мягкой остановки: $(grep -a 'apps:\|user:' "$log" | tail -3)"
echo "ok   reboot: начатый запрос дошёл, новым командам отказано, программы остановлены ($(grep -ao 'programs stopped in [0-9]* ms' "$log"))"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
echo "ok   stop"
