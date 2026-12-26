#!/usr/bin/env bash
# Самописец запросов входной точки в QEMU (`trace last|slow|errors` в консоли,
# kernel/src/request_trace.rs; manifests/trace.toml):
#   - обычный запрос, попадание в кэш, медленная программа, очередь, срок
#     ответа и уход клиента — каждый со своей фазой и в своём кольце;
#   - поток обычных запросов сбоев не вытесняет;
#   - параметров запроса в строках нет, без trace_sample нет и X-Request-ID;
#   - `trace watch` и экран `wsos requests` под нагрузкой: медленный путь — с
#     фазой, на которую ушло время, номера в путях закрыты, адресов и
#     параметров нет, вытесненные из памяти запросы сочтены, медленные — целы.
# Порядок отметок — gateway/src/check.rs (phases_are_marked_in_order).
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip trace: нет $BUN"; exit 0; }
source tools/env.sh
export HOST_PORT=${HOST_PORT:-20080}
source tools/qemu-server.sh
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
keys=$(mktemp -d)
trap 'rm -rf "${keys:?}"' EXIT
for key in host_ed25519 client; do ssh-keygen -q -t ed25519 -N '' -f "$keys/$key"; done
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys ROOTFS=$rootfs MANIFEST=manifests/trace.toml MEMORY=2G CPU=max TIMEOUT=300 \
    APP_PORT=3000 DATA_DISK='' MACHINE=q35
app=http://127.0.0.1:$((HOST_PORT + 2))
console() {
    timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes \
        -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
start_server trace
trap 'kill $qemu 2>/dev/null || true; rm -rf "${keys:?}"' EXIT
for ((i = 0; i < 180; i++)); do
    curl --silent --fail --max-time 3 --output /dev/null "$app/" && break
    sleep 1
done
code() { curl --silent --output /dev/null --write-out '%{http_code}' --max-time "${2:-20}" "$app$1" || true; }
# phase СТРОКА ФАЗА — целые миллисекунды фазы (пусто — фазы нет).
phase() { sed -n "s/.* $2 \([0-9]*\)\.[0-9].*/\1/p" <<<"$1"; }
one() { # one КОЛЬЦО ПУТЬ — последняя строка о пути
    local all
    all=$(console trace "$1" 500) || fail "trace $1: $all"
    grep -F ":3000$2 " <<<"$all" | tail -1
}

[[ $(code '/?token=SECRET') == 200 ]] || fail "/ не ответил"
line=$(one last /)
[[ $line == *" 200 "*" GET :3000/ "* ]] || fail "обычный запрос: «$line»"
grep -q SECRET <<<"$(console trace last 500)" && fail "параметры запроса в trace last"
grep -qi x-request-id <<<"$(curl --silent --head "$app/")" && fail "X-Request-ID без trace_sample"
grep -q ':3000/ ' <<<"$(console trace)" || fail "trace без слова — не last"
console trace often >/dev/null 2>&1 && fail "trace often принято"

[[ $(code '/cached?ttl=60&k=t') == 200 && $(code '/cached?ttl=60&k=t') == 200 ]] || fail "/cached"
line=$(one last /cached)
[[ $line == *"  hit"* && -z $(phase "$line" app) ]] || fail "попадание в кэш: «$line»"

[[ $(code '/work?ms=600') == 200 ]] || fail "/work?ms=600"
line=$(one slow /work)
ms=$(phase "$line" app)
((${ms:-0} >= 590)) || fail "медленная программа: «$line»"
echo "ok   обычный запрос, попадание в кэш, программа отвечала $ms мс"

pids=()
for ((i = 0; i < 8; i++)); do
    code '/work?ms=700' >/dev/null &
    pids+=($!)
done
wait "${pids[@]}"
line=$(console trace slow 500 | grep -F ':3000/work ' | grep ' queue ' | tail -1)
ms=$(phase "$line" queue)
((${ms:-0} >= 300)) || fail "очередь: «$line»"
echo "ok   восемь запросов при пределе 4: в очереди $ms мс"

got=$(code '/work?ms=20000' 30)
[[ $got == 504 ]] || fail "срок ответа: HTTP $got"
line=$(one errors /work)
[[ $line == *" 504 "* ]] || fail "504: «$line»"
curl --silent --max-time 0.5 "$app/work?ms=900" >/dev/null && fail "клиент не ушёл"
sleep 1
line=$(one errors /work)
[[ $line == *" --- "*"  cut off"* ]] || fail "уход клиента: «$line»"
# Колец три: обычные запросы (2048 последних) сбоев не вытесняют.
python3 -I - "$((HOST_PORT + 2))" <<'P'
import http.client, sys
c = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=30)
for _ in range(2300):
    c.request("GET", "/cached?ttl=60&k=t")
    r = c.getresponse()
    r.read()
    assert r.status == 200
    if r.will_close:
        c.close()
P
grep -q ':3000/work ' <<<"$(console trace last 500)" && fail "в последних — старые запросы"
grep -q ' 504 ' <<<"$(console trace errors)" || fail "504 вытеснен обычными запросами"
[[ $(console trace last 7 | wc -l) == 7 ]] || fail "trace last 7"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
echo "ok   504 и уход клиента — в trace errors, 2300 обычных запросов их не вытеснили"

# Свод по путям. stream ФАЙЛ ПЕРИОД СЕКУНД — поток, пока открыт ввод.
stream() {
    sleep "$3" | timeout 120 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes \
        -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "trace watch $2 --json" >"$1"
}
# load ПОТОКОВ ЗАПРОСОВ ПУТЬ — столько запросов в каждом потоке
load() {
    python3 -I - "$((HOST_PORT + 2))" "$@" <<'P'
import http.client, sys, threading
port, threads, n, path = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
def run():
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    for _ in range(n):
        c.request("GET", path)
        r = c.getresponse()
        r.read()
        if r.will_close:
            c.close()
all = [threading.Thread(target=run) for _ in range(threads)]
for t in all: t.start()
for t in all: t.join()
P
}
# lines ФАЙЛ ВЫРАЖЕНИЕ — о строках потока после первой (она — об истории);
# по пути p: g(p, поле) — сумма, phase(p) — самая долгая фаза
lines() {
    python3 -I - "$1" "$2" <<'P'
import collections, json, sys
v = [json.loads(l) for l in open(sys.argv[1])]
first, v = v[0], v[1:]
paths = [p for t in v for p in t["paths"]]
def g(path, field): return sum(p[field] for p in paths if p["path"] == path)
def phase(path):
    c = collections.Counter()
    for p in paths:
        if p["path"] == path: c.update(p["phases_us"])
    return c.most_common(1)[0][0] if c else None
print(eval(sys.argv[2]))
P
}
seen=$(mktemp -d)
trap 'kill $qemu 2>/dev/null || true; rm -rf "${keys:?}" "${seen:?}"' EXIT

# Окна — с запасом: на занятой машине запросы идут втрое дольше.
stream "$seen/app" 1 20 &
watching=$!
sleep 2
load 2 4 '/work?ms=500' &
loads=($!)
load 1 60 '/asset/7' &
loads+=($!)
load 1 3 '/reset/a@b.example?token=SECRET' &
loads+=($!)
wait "$watching" || fail "trace watch: $(cut -c1-300 "$seen/app")"
while IFS= read -r line; do
    python3 -I tools/console-schema.py trace-watch <<<"$line" || fail "trace watch не по схеме: $line"
done <"$seen/app"
[[ $(lines "$seen/app" 'g("/work", "requests"), phase("/work"), g("/work", "total_us") >= 4000000') == "(8, 'app', True)" ]] ||
    fail "медленная программа в своде: $(cat "$seen/app")"
[[ $(lines "$seen/app" 'g("/asset/*", "requests"), g("/reset/*", "requests") + g("(not found)", "requests")') == "(60, 3)" ]] ||
    fail "пути в своде: $(cat "$seen/app")"
[[ $(lines "$seen/app" '{(p["domain"], p["program"]) for p in paths if p["path"] == "/work"}') == "{('', 'app')}" ]] ||
    fail "программа в своде: $(cat "$seen/app")"
grep -q 'SECRET\|b\.example\|10\.0\.2\.' "$seen/app" && fail "в своде — данные посетителей: $(cat "$seen/app")"
[[ $(lines "$seen/app" 'g("/work", "max_us") >= 500000 and all(sum(n for _, n in p["latency_us"]) == p["requests"] for p in paths)') == True ]] ||
    fail "длительности в своде: $(cat "$seen/app")"
wait "${loads[@]}" || fail "запросы под сводом"
echo "ok   trace watch: медленная программа — фаза app, номера в путях закрыты, данных посетителей нет"

stream "$seen/queue" 1 20 &
watching=$!
sleep 2
load 12 2 '/work?ms=400' &
wait "$watching" || fail "trace watch: $(cut -c1-300 "$seen/queue")"
[[ $(lines "$seen/queue" 'g("/work", "requests"), phase("/work")') == "(24, 'queue')" ]] || fail "очередь в своде: $(cat "$seen/queue")"
echo "ok   trace watch: двенадцать запросов при пределе 4 — фаза queue"

stream "$seen/lost" 60 70 &
watching=$!
sleep 2
load 1 1 '/work?ms=500'
load 4 650 '/cached?ttl=60&k=t'
wait "$watching" || fail "trace watch: $(cut -c1-300 "$seen/lost")"
[[ $(lines "$seen/lost" 'v[0]["requests"] >= 2601 and v[0]["counted"] in range(2048, 2200) and g("/work", "requests") == 1') == True ]] ||
    fail "вытесненные запросы: $(cat "$seen/lost")"
echo "ok   trace watch: из 2600 запросов за строку сочтены последние, медленный не потерян"

shown=$(WSOS_SSH_KEY=$keys/client WSOS_SSH_PORT=$((HOST_PORT + 1)) WSOS_SSH_INSECURE=1 \
    tools/wsos requests wsos@127.0.0.1 --once </dev/null) || fail "wsos requests: $shown"
grep -q "GOES TO *PATH" <<<"$shown" && grep -q "GET /cached" <<<"$shown" || fail "wsos requests: $shown"
echo "$shown"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
echo "ok   wsos requests"
