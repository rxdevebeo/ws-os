#!/usr/bin/env bash
# Предел входной точки после сбоев программы в QEMU: обрывы опустили его до
# наименьшего, а потом все места заняли долгие запросы. Процессор свободен,
# значит, предел должен вырасти сам: раньше он рос только по законченным
# запросам, и остальные через 2 с получали 503.
#   tools/test-stall.sh
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip stall: нет $BUN"; exit 0; }
source tools/env.sh
mkdir -p out
ROOTFS=$(BUN=$BUN tools/bun-rootfs.sh)
export ROOTFS MANIFEST=manifests/stall.toml
export MEMORY=${MEMORY:-2G} PROFILE=${PROFILE:-release} CPU=max TIMEOUT=300 APP_PORT=3000
source tools/qemu-server.sh
start_server stall
port=$((HOST_PORT + 2))
for _ in $(seq 180); do curl -sf -o /dev/null --max-time 3 "http://127.0.0.1:$port/" && break; sleep 1; done
# Удача после каждого обрыва: автомат отключения и надзор за экземпляром
# считают ошибки подряд.
for _ in $(seq 60); do
    curl -s -o /dev/null --max-time 10 -d x "http://127.0.0.1:$port/drop" || true
    curl -sf -o /dev/null --max-time 10 "http://127.0.0.1:$port/" || fail "программа не отвечает после обрыва"
done
low=$(metric gw_limit)
((low < 16)) || fail "обрывы не опустили предел: $low"
sleep 3
python3 -I - "$port" "$low" <<'PY' || fail "очередь за долгими запросами"
import collections, http.client, sys, threading, time
port, low, clients = int(sys.argv[1]), sys.argv[2], 40
codes, times, door, start = collections.Counter(), [], threading.Lock(), time.monotonic()

def client(number):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=40)
    try:
        # Проброс порта в QEMU держит в очереди одно соединение.
        with door:
            c.connect()
        sent = time.monotonic()
        # Одинаковые адреса кэш свёл бы в один запрос.
        c.request("GET", f"/wait?n={number}&ms=12000")
        codes[c.getresponse().status] += 1
        times.append(round(time.monotonic() - sent, 1))
    except Exception as e:
        codes[type(e).__name__] += 1
    finally:
        c.close()

threads = [threading.Thread(target=client, args=[n]) for n in range(clients)]
[t.start() for t in threads]
[t.join() for t in threads]
took = time.monotonic() - start
# Все места — за срок в очереди (2 с): второго круга ожидания нет.
ok = set(codes) == {200} and max(times) < 20
print("ok  " if ok else "FAIL", f"stall: предел {low}, долгих запросов {clients}: ответы {dict(codes)} за {took:.0f} с, самый долгий {max(times)} с, медиана {sorted(times)[len(times) // 2]} с")
sys.exit(not ok)
PY
! grep -aq "panicked at" "$log" || fail "ядро упало"
