#!/usr/bin/env bash
# Две программы без доменов в QEMU: у каждой свой порт входной точки, а
# процесс HTTP — один на всех.
#   - простой keep-alive живёт, пока у его порта есть места: раньше занятые
#     всех портов сравнивали с местами одного, и он рвался через 1 с;
#   - программа, которая ненадолго перестала принимать соединения, получает
#     потом все запросы, пущенные к ней: раньше шестьдесят пятый отвечал 503;
#   - программа с кучей ядра по умолчанию держит все запросы, которые к ней
#     пускают: раньше — около 65 из 128, остальные ждали в очереди;
#   - большие тела и ответы многих клиентов сразу доходят целиком;
#   - брошенные клиентами запросы не занимают её очередь: новые отвечают 200.
#   tools/test-doors.sh
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip doors: нет $BUN"; exit 0; }
source tools/env.sh
mkdir -p out
ROOTFS=$(BUN=$BUN tools/bun-rootfs.sh)
# По 160 мест на порт; у QEMU один адрес клиента, предел на адрес — выше.
export ROOTFS MANIFEST=manifests/doors.toml WSOS_GATEWAY_CONNS=160 WSOS_GATEWAY_PER_IP=400
export MEMORY=${MEMORY:-2G} PROFILE=${PROFILE:-release} CPU=max TIMEOUT=300 APP_PORT=3000 TLS_PORT=3001
source tools/qemu-server.sh
start_server doors
one=$((HOST_PORT + 2)) two=$((HOST_PORT + 3))
for p in $one $two; do
    for _ in $(seq 180); do curl -sf -o /dev/null --max-time 3 "http://127.0.0.1:$p/" && break; sleep 1; done
done
python3 -I - "$one" "$two" "$url" <<'PY' || fail "входная точка"
import collections, hashlib, http.client, itertools, sys, threading, time, urllib.request
one, two, url = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
failed = False
# Одинаковые адреса кэш ответов свёл бы к одному запросу.
serial = itertools.count()

def check(what, ok, detail):
    global failed
    failed |= not ok
    print(("ok  " if ok else "FAIL"), f"doors: {what}: {detail}", flush=True)

# Проброс порта в QEMU держит в очереди одно соединение, и пачка подключений
# теряла бы SYN, по секунде на каждый.
door = threading.Lock()
def connect(c):
    with door:
        c.connect()
        time.sleep(0.01)

def get(port, path, timeout=60):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        connect(c)
        c.request("GET", f"{path}&n={next(serial)}")
        r = c.getresponse()
        r.read()
        return r.status
    except Exception as e:
        return type(e).__name__
    finally:
        c.close()

def many(n, port, path):
    got = []
    threads = [threading.Thread(target=lambda: got.append(get(port, path))) for _ in range(n)]
    [t.start() for t in threads]
    return threads, got

def metric(name):
    for line in urllib.request.urlopen(f"{url}/metrics", timeout=10).read().decode().splitlines():
        if line.startswith(name + " "):
            return line.split()[1]

# Свободные каналы после keep-alive обошли бы очередь, поэтому он — последним.
# Брошенные: программа two не принимает соединений 20 с.
blocked = threading.Thread(target=get, args=(two, "/block?ms=20000"))
blocked.start()
began = time.monotonic()
time.sleep(1)
for _ in range(8):
    left = [http.client.HTTPConnection("127.0.0.1", two, timeout=20) for _ in range(40)]
    [connect(c) for c in left]
    [c.request("GET", f"/slow?n={next(serial)}") for c in left]
    time.sleep(0.5)
    [c.close() for c in left]
    time.sleep(0.2)
print(f"     брошено 320 за {time.monotonic() - began:.1f} с, отказов контура {metric('gw_rejected')}", flush=True)
assert blocked.is_alive(), "программа уже отвечает: брошенные опоздали"
threads, got = many(30, two, "/slow?ms=0")
[t.join() for t in threads]
check("30 запросов после 320 брошенных", got == [200] * 30, dict(collections.Counter(got)))

# Очередь: предел запросов растёт под нагрузкой, потом программа замирает —
# меньше чем на 2 с, которые запрос ждёт места сверх предела.
# Кто ждал места сверх предела дольше 2 с, получает 503 от контура — это не
# отказ очереди программы, и такие сочтены отдельно.
waited = int(metric("gw_rejected_queue"))
def refused(what, codes):
    global waited
    late, waited = int(metric("gw_rejected_queue")) - waited, int(metric("gw_rejected_queue"))
    check(what, set(codes) <= {200, 503} and codes[503] == late and codes[200] > late * 10, f"{dict(codes)}, из них ждали предела {late}")

stop, codes = time.monotonic() + 40, collections.Counter()
def load():
    while time.monotonic() < stop:
        codes[get(one, "/slow?ms=1500")] += 1
threads = [threading.Thread(target=load) for _ in range(125)]
[t.start() for t in threads]
time.sleep(38)
print("     предел запросов:", metric("gw_limit"), flush=True)
[t.join() for t in threads]
refused("нагрузка до потолка предела", codes)
peak = int(urllib.request.urlopen(f"http://127.0.0.1:{one}/peak?n=peak", timeout=20).read())
check("запросов в работе сразу при пределе 128", peak >= 110, peak)

# Каналы больших тел и ответов растут за счёт кучи программы; кому её не
# хватило, идёт узким каналом, но доходит целиком.
body = bytes(range(251)) * 1200
want = f"{len(body)} {hashlib.sha256(body).hexdigest()}\n".encode()
answer = bytes(i % 251 for i in range(400 * 1024))
def whole(up):
    c = http.client.HTTPConnection("127.0.0.1", one, timeout=90)
    try:
        connect(c)
        c.request(*(("POST", f"/echo?n={next(serial)}", body) if up else ("GET", f"/big?kib=400&n={next(serial)}")))
        r = c.getresponse()
        ok = r.read() == (want if up else answer)
        return r.status if ok else "искажён"
    except Exception as e:
        return type(e).__name__
    finally:
        c.close()
got = []
threads = [threading.Thread(target=lambda up=i % 2: got.append(whole(up))) for i in range(100)]
[t.start() for t in threads]
[t.join() for t in threads]
refused("50 загрузок по 294 КиБ и 50 ответов по 400 КиБ", collections.Counter(got))
threading.Thread(target=get, args=(one, "/block?ms=1700")).start()
time.sleep(0.1)
threads, got = many(120, one, "/slow?ms=0")
[t.join() for t in threads]
refused("120 запросов к замершей на 1,7 с программе", collections.Counter(got))
# Простой: по 80 соединений из 160 мест на каждый порт.
held = [http.client.HTTPConnection("127.0.0.1", p, timeout=20) for p in (one, two) for _ in range(80)]
def ask(c):
    c.auto_open = 0
    try:
        c.request("GET", "/")
        r = c.getresponse()
        r.read()
        return r.status
    except Exception as e:
        return type(e).__name__
[connect(c) for c in held]
first = collections.Counter(map(ask, held))
time.sleep(5)
again = collections.Counter(map(ask, held))
check("160 соединений keep-alive после 5 с простоя", first == again == {200: 160}, f"{dict(first)}, {dict(again)}")
[c.close() for c in held]
sys.exit(failed)
PY
log_settled
grep -aq "EXCEPTION\|panicked" "$log" && fail "ошибка в логе ядра"
grep -aq "restarting the instance" "$log" && fail "экземпляр перезапущен"
echo "ok   doors"
