#!/usr/bin/env bash
# Обрыв сети на 7 с, пока программа готовит ответ: ответ уходит в обрыв, повтор
# ядра на 6-й секунде тоже, следующий — на 13-й. Соединение должно его
# дождаться (`SILENT_STALL_MS`), а клиент, который на связи и не читает, — нет
# (`SEND_STALL_MS`, tools/gateway-probe.py).
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip outage: нет $BUN"; exit 0; }
ROOTFS=$(BUN=$BUN tools/bun-rootfs.sh)
source tools/qemu-server.sh
export ROOTFS WSOS_INIT="/bin/bun /app/load.js" MEMORY=2G CPU=max TIMEOUT=300 APP_PORT=3000
start_server outage
for ((i = 0; i < 180; i++)); do
    grep -aq "load app listening on" "$log" && break
    sleep 1
done
((i < 180)) || fail "программа не запустилась"
slow=$(metric conn_slow)
python3 -I - $((HOST_PORT + 2)) $((HOST_PORT + 4)) <<'PY' || fail "соединение не пережило обрыв"
import http.client, json, socket, sys, time

# Монитор — заранее: между ответом и обрывом не должно пройти и 0,1 с.
monitor = socket.create_connection(("127.0.0.1", int(sys.argv[2])), timeout=10)
replies = monitor.makefile("r")

def execute(command, **arguments):
    monitor.sendall(json.dumps({"execute": command, "arguments": arguments}).encode() + b"\n")
    while "return" not in (reply := json.loads(replies.readline())):
        assert "error" not in reply, reply

def link(up):
    execute("set_link", name="n0", up=up)

replies.readline()
execute("qmp_capabilities")
c = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=30)
c.request("GET", "/")
r = c.getresponse()
assert r.status == 200 and r.read(), "первый ответ"
c.request("GET", "/work?ms=700")
time.sleep(0.3)
link(False)
try:
    time.sleep(7)
finally:
    link(True)
start = time.monotonic()
r = c.getresponse()
assert r.status == 200 and r.read() == b"work 700 ms\n", "второй ответ"
print(f"ответ через {time.monotonic() - start:.1f} с после обрыва")
PY
[[ $(metric conn_slow) == "$slow" ]] || fail "conn_slow $(metric conn_slow), было $slow"
log_lacks "EXCEPTION\|panic" || fail "ошибка в логе ядра"
echo "ok   outage: открытое соединение пережило обрыв сети на 7 с"
