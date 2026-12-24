#!/usr/bin/env bash
# Автомат отключения и перезапуск программы в QEMU (manifests/breaker.toml):
# программа падает и поднимается 10 с, запросы двух клиентов тем временем
# получают 502 и открывают автомат, пауза растёт: 1, 2, 4, 8 с. Как только
# программа снова слушает, она получает запросы, а не ждёт конца паузы.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip breaker: нет $BUN"; exit 0; }
ROOTFS=$(BUN=$BUN tools/bun-rootfs.sh)
source tools/qemu-server.sh
export ROOTFS MANIFEST=manifests/breaker.toml MEMORY=2G CPU=max TIMEOUT=300 APP_PORT=3000 WSOS_TRUST_GATEWAY=0 WSOS_RESTART=1
start_server breaker
for ((i = 0; i < 180; i++)); do
    grep -aq "slow-start: listening" "$log" && break
    sleep 1
done
((i < 180)) || fail "программа не запустилась"
python3 -I - $((HOST_PORT + 2)) <<'PY' || fail "программа поднялась, а запросы получают отказ"
import http.client, sys, time
port = int(sys.argv[1])

def get(path, client):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    try:
        c.request("GET", path, headers={"X-Forwarded-For": f"203.0.113.{client}"})
        r = c.getresponse()
        return r.status, r.read()
    except OSError as e:
        return 0, str(e).encode()
    finally:
        c.close()

assert get("/exit", 1)[0] == 200, "/exit"
time.sleep(0.5)
seen, end, n = {}, time.monotonic() + 90, 0
while time.monotonic() < end:
    status, body = get("/", 1 + n % 2)
    n += 1
    if status == 200:
        break
    seen[status] = seen.get(status, 0) + 1
    time.sleep(0.1)
assert status == 200, f"нет ответа 90 с: {seen}"
late = int(body)
print(f"до подъёма: 502 — {seen.get(502, 0)}, 503 — {seen.get(503, 0)}; первый ответ через {late} мс после него")
assert seen.get(503, 0) > seen.get(502, 0), "автомат не открывался"
assert late < 1500, "программа ждала конца паузы"
PY
log_has "port 3000: the program is up again" || fail "нет строки об автомате"
grep -q "EXCEPTION\|panic" "$log" && fail "ошибка в логе ядра"
echo "ok   breaker: поднявшаяся программа получает запросы сразу"
