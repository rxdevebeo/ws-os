#!/usr/bin/env bash
# Самописец запросов входной точки в QEMU (`trace last|slow|errors` в консоли,
# kernel/src/request_trace.rs; manifests/trace.toml):
#   - обычный запрос, попадание в кэш, медленная программа, очередь, срок
#     ответа и уход клиента — каждый со своей фазой и в своём кольце;
#   - поток обычных запросов сбоев не вытесняет;
#   - параметров запроса в строках нет, без trace_sample нет и X-Request-ID.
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
console trace last 500 | grep -q SECRET && fail "параметры запроса в trace last"
curl --silent --head "$app/" | grep -qi x-request-id && fail "X-Request-ID без trace_sample"
console trace | grep -q ':3000/ ' || fail "trace без слова — не last"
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
console trace last 500 | grep -q ':3000/work ' && fail "в последних — старые запросы"
console trace errors | grep -q ' 504 ' || fail "504 вытеснен обычными запросами"
[[ $(console trace last 7 | wc -l) == 7 ]] || fail "trace last 7"
grep -aq "EXCEPTION\|panicked" "$log" && fail "ошибка в логе ядра"
echo "ok   504 и уход клиента — в trace errors, 2300 обычных запросов их не вытеснили"
