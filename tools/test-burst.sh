#!/usr/bin/env bash
# Пул соединений к базе на той же машине в QEMU: приложение открывает 100 сразу,
# пока база занята 400 мс. Все принимаются, как только база освободится:
# раньше очередь порта держала 32, и остальные повторяли SYN через секунду.
# То же к программе за входной точкой: 30 соединений напрямую к её порту
# (очередь держала 4). И программа с двумя сотнями слушающих портов.
#   tools/test-burst.sh
#   tools/test-burst.sh many   машина с 16 ГиБ: база без kernel_heap_kib держит
#                              600 соединений соседа (с 8 МиБ — около 300)
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip burst: нет $BUN"; exit 0; }
source tools/env.sh
many=
[[ ${1:-} != many ]] || many=1
mkdir -p out
manifest=manifests/burst.toml
if [[ $many ]]; then
    manifest=out/burst-many.toml
    MEMORY=${MEMORY:-16G}
    # Первый ключ — у base, программы только с listen.
    sed '0,/^kernel_heap_kib = .*/{//d}' manifests/burst.toml >"$manifest"
fi
ROOTFS=$(BUN=$BUN tools/bun-rootfs.sh)
export ROOTFS MANIFEST=$manifest MEMORY=${MEMORY:-4G} PROFILE=${PROFILE:-release} SMP=2 CPU=max TIMEOUT=300 APP_PORT=3000
source tools/qemu-server.sh
start_server burst
app=http://127.0.0.1:$((HOST_PORT + 2))
for _ in $(seq 180); do curl -sf -o /dev/null --max-time 3 "$app/" && break; sleep 1; done
curl -sf --max-time 30 "$app/burst?n=5" >/dev/null || fail "приложение не отвечает"
burst() { # burst СОЕДИНЕНИЙ ПОРТ КТО
    local best=99999 all= good ms
    for _ in 1 2 3; do
        read -r good ms < <(curl -sf --max-time 30 "$app/burst?n=$1&to=$2") || fail "$3: нет ответа"
        all+=" $good/$ms"
        ((good == $1)) || fail "$3: открыто $good соединений из $1:$all"
        ((ms < best)) && best=$ms
        sleep 1
    done
    # 600 сразу — больше очереди порта: здесь проверяется куча, а не срок.
    [[ $many ]] || ((best < 950)) || fail "$3: последнее из $1 соединений ждало повтора SYN: $best мс (принято/мс:$all)"
    echo "ok   burst: $3: $1 соединений разом, последнее через $best мс (принято/мс:$all)"
}
if [[ $many ]]; then
    burst 600 7000 "порт для соседей без kernel_heap_kib"
    echo "ok   burst many"
    exit 0
fi
burst 100 7000 "порт для соседей"
burst 30 3001 "порт за входной точкой"
for _ in $(seq 60); do log_has "ports: 200 listen, all answer" && break; sleep 1; done
log_has "ports: 200 listen, all answer" || fail "программа с 200 слушающими портами: $(grep -a 'ports\[' "$log" | tail -3)"
echo "ok   burst: 200 слушающих портов в 32 МиБ кучи ядра, все отвечают"
log_lacks "panicked at" || fail "ядро упало"
echo "ok   burst"
