#!/usr/bin/env bash
# Офис за общим NAT и программа с шестью экземплярами в QEMU: 150 клиентов с
# одного адреса, каждый держит соединение и ждёт медленный ответ. На машине с
# 4 ГБ приняты все, и все запросы идут сразу: раньше адресу доставалось 48
# соединений при любой памяти, а программе — 128 запросов при любом числе
# экземпляров.
#   tools/test-office.sh
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip office: нет $BUN"; exit 0; }
source tools/env.sh
mkdir -p out
ROOTFS=$(BUN=$BUN tools/bun-rootfs.sh)
# Адрес клиента у QEMU один; без исключения для шлюза пределы на адрес в силе.
export ROOTFS MANIFEST=manifests/office.toml WSOS_TRUST_GATEWAY=0
export MEMORY=${MEMORY:-4G} PROFILE=${PROFILE:-release} CPU=max TIMEOUT=300 APP_PORT=3000
source tools/qemu-server.sh
start_server office
port=$((HOST_PORT + 2))
for _ in $(seq 180); do curl -sf -o /dev/null --max-time 3 "http://127.0.0.1:$port/" && break; sleep 1; done
python3 -I - "$port" <<'PY' || fail "офис за одним адресом"
import collections, http.client, itertools, sys, threading, time
port, clients = int(sys.argv[1]), 150
serial, codes, spans, door = itertools.count(), collections.Counter(), [], threading.Lock()
until = time.monotonic() + 40

def client():
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    try:
        # Проброс порта в QEMU держит в очереди одно соединение.
        with door:
            c.connect()
            time.sleep(0.01)
        while time.monotonic() < until:
            c.request("GET", f"/span?ms=1000&n={next(serial)}")
            r = c.getresponse()
            text = r.read()
            codes[r.status] += 1
            if r.status == 200:
                spans.append(tuple(map(int, text.split())))
    except Exception as e:
        codes[type(e).__name__] += 1
    finally:
        c.close()

threads = [threading.Thread(target=client) for _ in range(clients)]
[t.start() for t in threads]
[t.join() for t in threads]
now = peak = 0
for _, step in sorted([(a, 1) for a, _ in spans] + [(b, -1) for _, b in spans]):
    now += step
    peak = max(peak, now)
ok = peak >= 140 and set(codes) == {200}
print("ok  " if ok else "FAIL", f"office: {clients} клиентов с одного адреса: сразу в работе {peak}, ответы {dict(codes)}")
sys.exit(not ok)
PY
! grep -aq "panicked at" "$log" || fail "ядро упало"
