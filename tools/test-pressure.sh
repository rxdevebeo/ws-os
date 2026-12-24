#!/usr/bin/env bash
# Потерянное время по программам (`pressure` в консоли, `lost_us_total` в
# метриках, kernel/src/user/pressure.rs; manifests/pressure.toml) в QEMU с
# двумя ядрами. p99 растёт тремя способами, и отчёт называет причину:
#   - ядро занято соседями (cpu), своя квота исчерпана (quota), медленный
#     диск (disk): у своей программы растёт своя причина, остальные — нет;
#   - в простое с сотнями открытых соединений все показатели около нуля.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip pressure: нет $BUN"; exit 0; }
source tools/env.sh
export HOST_PORT=${HOST_PORT:-20080}
source tools/qemu-server.sh
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
keys=$(mktemp -d)
trap 'rm -rf "${keys:?}"' EXIT
for key in host_ed25519 client; do ssh-keygen -q -t ed25519 -N '' -f "$keys/$key"; done
cp "$keys/client.pub" "$keys/authorized_keys"
truncate -s 256M "$keys/data.img"
fwd=hostfwd=tcp:127.0.0.1
netdev=user,id=n0,$fwd:$HOST_PORT-10.0.2.15:8080,$fwd:$((HOST_PORT + 1))-10.0.2.15:22
for ((k = 0; k < 5; k++)); do netdev+=,$fwd:$((HOST_PORT + 10 + k))-10.0.2.15:$((3000 + k * 100)); done
export NETDEV=$netdev WSOS_SSH_DIR=$keys ROOTFS=$rootfs MANIFEST=manifests/pressure.toml MEMORY=3G \
    CPU=max SMP=2 TIMEOUT=300 DATA_DISK=$keys/data.img DATA_BUS=blk MACHINE=q35 HOST_FLUSH=0
console() {
    timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes \
        -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
start_server pressure
trap 'kill $qemu 2>/dev/null || true; rm -rf "${keys:?}"' EXIT
declare -A url
k=0
for p in busy capped store rival rival2; do
    url[$p]=http://127.0.0.1:$((HOST_PORT + 10 + k++))
    path=/
    [[ $p == store ]] && path=/init
    for ((i = 0; i < 240; i++)); do
        curl --silent --fail --max-time 3 --output /dev/null "${url[$p]}$path" && break
        sleep 1
    done
    curl --silent --fail --max-time 20 --output /dev/null "${url[$p]}$path" || fail "$p не отвечает"
done

# phase ИМЯ ПРОГРАММА ПУТЬ СЕКУНД — запросы по одному; печатает
# «p50 p99 cpu quota disk», доли — в процентах времени.
phase() {
    local before after
    before=$(date +%s%N; console metrics | grep '^lost_us_total{program="'"$1"'"')
    python3 -I - "${url[$1]}" "$2" "$3" >"$keys/times" <<'P'
import sys, time, urllib.request
url, path, seconds = sys.argv[1], sys.argv[2], float(sys.argv[3])
times, end, k = [], time.time() + seconds, 0
while time.time() < end:
    k += 1
    t = time.time()
    if path == "idle":
        time.sleep(0.5)
    else:
        with urllib.request.urlopen(url + path.replace("{k}", str(int(t * 1e6))), timeout=60) as r:
            r.read()
    times.append((time.time() - t) * 1000)
times.sort()
print(round(times[len(times) // 2]), round(times[min(len(times) - 1, len(times) * 99 // 100)]))
P
    after=$(date +%s%N; console metrics | grep '^lost_us_total{program="'"$1"'"')
    python3 -I - "$before" "$after" "$(cat "$keys/times")" <<'P'
import re, sys
def parse(s):
    lines = s.splitlines()
    return int(lines[0]) / 1000, {re.search('cause="(\\w+)"', l)[1]: int(l.split()[-1]) for l in lines[1:]}
(t0, a), (t1, b) = parse(sys.argv[1]), parse(sys.argv[2])
print(sys.argv[3], *(round((b[c] - a[c]) * 100 / (t1 - t0)) for c in ("cpu", "quota", "disk")))
P
}
check() { # check ИМЯ «p50 p99 cpu quota disk» CPU QUOTA DISK — границы «>=N» или «<=N»
    local name=$1 got=$2 i=0 v
    read -r p50 p99 cpu quota disk <<<"$got"
    for v in "$cpu" "$quota" "$disk"; do
        (($v ${3})) || fail "$name: p99 $p99 мс, cpu $cpu%, quota $quota%, disk $disk% (ждали $want)"
        shift
    done
    echo "ok   $name: p50 $p50, p99 $p99 мс; ждала: cpu $cpu%, quota $quota%, disk $disk%"
}

# Открытые соединения, которые ничего не просят.
python3 -I - "$((HOST_PORT + 10))" <<'P' &
import socket, sys, time
held = []
for _ in range(400):
    s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=10)
    s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    s.recv(4096)
    held.append(s)
time.sleep(600)
P
holder=$!
trap 'kill $holder $qemu 2>/dev/null || true; rm -rf "${keys:?}"' EXIT
sleep 8
for p in busy capped store; do
    want="около нуля" check "$p в простое" "$(phase "$p" idle 10)" '<=3' '<=3' '<=3'
done

# Без помех программа тоже ждёт ядра: спящее ядро просыпается не сразу, и под
# эмуляцией на занятом компьютере это заметно. Ответ считается долго, чтобы
# пробуждение в нём терялось, а помеха — это прибавка к своей доле.
got=$(phase busy '/cpu?ms=60' 10)
want="всё мало" check "busy без помех" "$got" '<=25' '<=3' '<=3'
own=$(cut -d' ' -f3 <<<"$got")

rivals_used() {
    console ps | awk '/^cpu rival2?:/ { for (i = 1; i < NF; i++) if ($i == "used") n += $(i + 1) } END { print n + 0 }'
}
pids=()
for ((i = 0; i < 4; i++)); do
    for p in rival rival2; do
        (while :; do curl --silent --max-time 60 --output /dev/null "${url[$p]}/hash?n=$((300000000 + i))" || true; done) &
        pids+=($!)
    done
done
sleep 3
got=$(phase busy '/cpu?ms=60' 15)
console pressure
kill "${pids[@]}" 2>/dev/null || true
want="cpu" check "busy рядом с двумя соседями" "$got" ">=$((own + 15))" '<=5' '<=5'
for ((i = 0; i < 60; i++)); do # недосчитанное соседями
    a=$(rivals_used); sleep 2
    b=$(rivals_used)
    ((b - a < 100)) && break
done

want="quota" check "capped за своей квотой" "$(phase capped '/cpu?ms=8' 15)" "<=$((own + 10))" '>=40' '<=3'

python3 tools/qmp.py "127.0.0.1:$((HOST_PORT + 4))" block_set_io_throttle \
    '{"device":"data","bps":0,"bps_rd":0,"bps_wr":0,"iops":0,"iops_rd":0,"iops_wr":10}' >/dev/null
got=$(phase store '/insert?k={k}' 30)
console pressure | sed -n '1,2p;/^store/p'
want="disk" check "store на медленном диске" "$got" "<=$((own + 10))" '<=3' '>=50'
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
echo "ok   причины роста p99 различимы"
