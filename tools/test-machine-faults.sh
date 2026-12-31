#!/usr/bin/env bash
# Отказы машины и гипервизора, которые не вызвать из гостя, в QEMU с четырьмя
# ядрами (manifests/volume.toml, userland/js/volume.js — SQLite на томе). Всё
# это время программа фиксирует вставки, а ядро отвечает на /healthz.
#   1. NMI без причины, по кругу на все ядра: машина работает, лог не залит.
#   2. Занятый хост: один vCPU стоит от 0,1 до 3 с, остальные идут
#      (tools/vcpu-stop.py). Ни паники, ни сброса; после — всё отвечает.
#   3. Живая миграция посреди вставок на другую машину QEMU: соединения и
#      программа продолжают там, часы верны, подтверждённые строки на месте.
#   4. Диск выпусков отвечает EIO на запись: release set отказывает и говорит
#      почему, система работает; исправный диск принимает выпуск. EIO на
#      чтении слота при загрузке: запускается образ.
#   5. Том отцеплен на ходу (LUN virtio-scsi, как у Hetzner Cloud): программа
#      получает ошибку, а не зависает, ядро отвечает; после перезагрузки с
#      томом все подтверждённые строки на месте.
#   NMI_COUNT (5000), STOPS (40) — сколько раз.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip machine-faults: нет $BUN"; exit 0; }
source tools/env.sh
source tools/qemu-server.sh
NMI_COUNT=${NMI_COUNT:-5000}
STOPS=${STOPS:-40}

mkdir -p out
work=$(mktemp -d out/test-machine-faults.XXXXXX)
keys=$(mktemp -d)
nbd=
qemu=
cleanup() {
    for p in $qemu $nbd $(jobs -p); do kill "$p" 2>/dev/null || true; done
    rm -rf "$keys"
}
secrets=$keys/secrets
mkdir -p "$secrets/release" "$secrets/ssh" "$work/rel/bin"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
python3 -I tools/ssh-keys.py host-seed "$keys/host_ed25519" >"$secrets/ssh/host_ed25519"
export WSOS_SSH_DIR=$keys
ssh-keygen -q -t ed25519 -N "" -C release -f "$keys/release"
cp "$keys/release.pub" "$secrets/release/ed25519.pub"
truncate -s 256M "$work/data.img"
truncate -s 160M "$work/releases.img"
cargo build -q -p wsos-userland --target x86_64-unknown-none --release --target-dir "$WSOS_TARGET_DIR"
cp "$WSOS_TARGET_DIR/x86_64-unknown-none/release/hello" "$work/rel/bin/hello"
printf 'volume = true\n\n[program.v2]\ncommand = ["/bin/hello"]\nprofile = "bun"\nrestart = false\n' >"$work/v2.toml"
wsos_bundle "$work/v2.img" --rootfs "$work/rel" --manifest "$work/v2.toml" >/dev/null
ssh-keygen -q -Y sign -f "$keys/release" -n wsos-release "$work/v2.img" </dev/null

nbd_port=$((HOST_PORT + 20))
faults=$work/nbd.faults
python3 -I tools/nbd-faults.py "$nbd_port" "$work/releases.img" "$faults" >"$work/nbd.log" 2>&1 &
nbd=$!

rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
export ROOTFS=$rootfs SECRETS=$secrets MANIFEST=manifests/volume.toml MEMORY=2G CPU=max SMP=4 TIMEOUT=300 APP_PORT=3000
export DATA_DISK=$work/data.img DATA_BUS=scsi DATA_HOTPLUG=1 RELEASE_DISK=nbd://127.0.0.1:$nbd_port
export QEMU_WRAP="python3 -I tools/vcpu-stop.py run $work/vcpu.sock"
port=$HOST_PORT
app=http://127.0.0.1:$((port + 2))
img=out/test-machine-faults.img

get() { curl --silent --show-error --fail-with-body --max-time "${2:-60}" "$app$1"; }
retry() { local n=$1 i; shift; for ((i = 0; i < n; i++)); do "$@" && return 0; sleep 1; done; return 1; }
console() {
    timeout 120 ssh -F /dev/null -p "$((port + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@"
}
acked() { grep -aho "burst acked [0-9]*" "$log" "$@" | awk '{ if ($3 > m) m = $3 } END { print m + 0 }'; }
# Вставки идут дальше: подтверждённых стало больше.
goes_on() {
    local was i
    was=$(acked)
    for ((i = 0; i < 60; i++)); do (($(acked) > was)) && return 0; sleep 1; done
    return 1
}
alive() { # alive ПОСЛЕ_ЧЕГО
    curl --silent --fail --max-time 20 --output /dev/null "$url/healthz" || fail "$1: /healthz не отвечает: $(tail -4 "$log")"
    log_lacks "EXCEPTION\|panicked\|panic:" || fail "$1: ошибка ядра: $(grep -a 'EXCEPTION\|panic' "$log" | head -3)"
    kill -0 $qemu 2>/dev/null || fail "$1: машина сброшена: $(tail -4 "$log")"
}
boot() {
    if [[ -n $qemu ]]; then
        kill $qemu 2>/dev/null || true
        wait $qemu 2>/dev/null || true
    fi
    rm -f "$work/vcpu.sock"
    start_server machine-faults "$@"
    trap cleanup EXIT
}

trap cleanup EXIT
boot
wait_log "app\[[0-9]*\]: volume app listening" 180 || fail "приложение не запустилось: $(tail -4 "$log")"
get /init >/dev/null || fail "/init"
get "/burst?from=1" >/dev/null || fail "/burst"
goes_on || fail "вставки не идут"

# 1. NMI.
python3 -I - "$((port + 4))" "$NMI_COUNT" <<'PY' || fail "inject-nmi"
import json, socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
f = s.makefile("rwb")
f.readline()
def call(command):
    f.write(json.dumps({"execute": command}).encode() + b"\n")
    f.flush()
    while True:
        r = json.loads(f.readline())
        if "event" not in r:
            return r
call("qmp_capabilities")
for _ in range(int(sys.argv[2])):
    r = call("inject-nmi")
    assert "return" in r, r
PY
alive "NMI"
goes_on || fail "NMI: вставки встали"
lines=$(grep -ac "NMI at rip\|NMI without" "$log" || true)
((lines > 0)) || fail "NMI не дошли до ядра"
((lines <= 100)) || fail "NMI залили лог: $lines строк"
echo "ok   $NMI_COUNT NMI на каждое ядро под нагрузкой: работа идёт, строк в логе $lines"

# 2. Остановка одного vCPU.
mapfile -t threads < <(qmp query-cpus-fast | python3 -c 'import json,sys; [print(c["thread-id"]) for c in json.load(sys.stdin)]')
((${#threads[@]} == 4)) || fail "потоков vCPU ${#threads[@]}"
for ((k = 0; k < STOPS; k++)); do
    ms=$((100 + RANDOM % 900))
    ((k % 10 == 9)) && ms=3000
    cpu=$((k % 4))
    out=$(python3 -I tools/vcpu-stop.py stop "$work/vcpu.sock" "${threads[cpu]}" $ms 2>&1) || fail "остановка vCPU $cpu: $out"
    kill -0 $qemu 2>/dev/null || fail "vCPU $cpu стоял $ms мс: машина сброшена: $(tail -6 "$log")"
done
alive "остановка vCPU"
goes_on || fail "остановка vCPU: вставки встали"
echo "ok   $STOPS остановок одного vCPU на 0,1–3 с: работа идёт"

# 3. Живая миграция.
wall() { # расхождение часов гостя и хоста, с
    python3 -c 'import sys,time,email.utils; print(round(abs(time.time() - email.utils.parsedate_to_datetime(sys.argv[1]).timestamp()), 1))' \
        "$(curl --silent --max-time 10 --head "$url/healthz" | tr -d '\r' | sed -n 's/^[Dd]ate: //p')"
}
before=$(wall 2>/dev/null || echo "")
from_log=$log
to_port=$((port + 40))
incoming=$((port + 50))
new_log=out/test-machine-faults.moved.log
HOST_PORT=$to_port QMP_PORT=$((to_port + 4)) IMG=$img tools/qemu.sh -incoming "tcp:127.0.0.1:$incoming" </dev/null >"$new_log" 2>&1 &
moved=$!
# Порт — по списку слушающих: пробное соединение QEMU принял бы за миграцию.
listening=$(printf ':%04X 00000000:0000 0A' "$incoming")
for ((i = 0; i < 300; i++)); do
    grep -q "$listening" /proc/net/tcp && break
    kill -0 $moved 2>/dev/null || fail "вторая машина не запустилась: $(tail -3 "$new_log")"
    sleep 0.1
done
((i < 300)) || fail "вторая машина не ждёт миграции: $(tail -3 "$new_log")"
qmp migrate-set-parameters '{"max-bandwidth": 2000000000, "downtime-limit": 500}' >/dev/null || fail "параметры миграции"
qmp migrate "{\"uri\": \"tcp:127.0.0.1:$incoming\"}" >/dev/null || fail "миграция не началась"
for ((i = 0; i < 180; i++)); do
    state=$(qmp query-migrate)
    grep -q '"status": "completed"' <<<"$state" && break
    grep -q '"status": "failed"' <<<"$state" && fail "миграция: $state; $(tail -3 "$new_log")"
    sleep 1
done
grep -q '"status": "completed"' <<<"$state" || fail "миграция не кончилась: $state"
down=$(grep -o '"downtime": [0-9]*' <<<"$state" | head -1)
last=$(acked)
kill $qemu 2>/dev/null || true
wait $qemu 2>/dev/null || true
qemu=$moved
log=$new_log
port=$to_port
HOST_PORT=$to_port
url=http://127.0.0.1:$port
app=http://127.0.0.1:$((port + 2))
retry 30 curl --silent --fail --max-time 5 --output /dev/null "$url/healthz" || fail "после миграции /healthz не отвечает: $(tail -4 "$log")"
alive "миграция"
goes_on || fail "после миграции вставки встали: $(tail -4 "$log")"
check=$(get /check 120) || fail "/check после миграции: $check"
[[ $check == ok ]] || fail "integrity_check после миграции: $check"
n=$(get "/count?from=1&to=$last")
((n == last)) || fail "миграция потеряла строки: $n из $last"
after=$(wall 2>/dev/null || echo "")
[[ -z $after ]] || awk -v a="$after" 'BEGIN { exit !(a < 3) }' || fail "часы после миграции расходятся на $after с (до — $before)"
echo "ok   живая миграция под нагрузкой (${down:-downtime ?} мс): вставки идут дальше, $last подтверждённых строк на месте${after:+, часы расходятся на $after с}"

# 4. Ошибки диска выпусков.
echo write >"$faults"
out=$(cat "$work/v2.img.sig" "$work/v2.img" | console release set 2>&1) && fail "release set при ошибке записи принят: $out"
[[ -n $out ]] || fail "release set при ошибке записи молчит"
echo "     отказ: $(tail -1 <<<"$out")"
alive "ошибка записи выпуска"
goes_on || fail "ошибка записи выпуска: вставки встали"
rm -f "$faults"
out=$(cat "$work/v2.img.sig" "$work/v2.img" | console release set 2>&1) || fail "release set на исправном диске: $out"
grep -q "signature ok" <<<"$out" || fail "release set на исправном диске: $out"
echo "ok   EIO на записи выпуска: отказ с причиной, система работает; после исправления выпуск записан"

# 5. Том отцеплен.
goes_on || fail "вставки встали до отцепления тома"
qmp device_del '{"id": "datadev"}' >/dev/null || fail "device_del"
sleep 1
start=$(date +%s)
out=$(get "/file?name=gone.txt&data=x" 100 2>&1) && fail "запись на отцеплённый том подтверждена: $out"
waited=$(($(date +%s) - start))
((waited < 90)) || fail "программа ждала отцеплённый том $waited с"
last=$(acked)
alive "том отцеплен"
sleep 10
alive "том отцеплен, 10 с спустя"
(($(metric vol_errors) > 0)) || fail "ошибки тома не видны: vol_errors $(metric vol_errors)"
out=$(console status 2>&1) || fail "status без тома: $out"
grep -q "^volume-error: the data volume does not save" <<<"$out" || fail "status молчит об отказе тома: $out"
echo "ok   том отцеплен на ходу: программа получила ошибку через $waited с, ядро отвечает"
# Диск вернули на то же место: том сохраняет снова, без перезагрузки.
qmp device_add '{"driver": "scsi-hd", "id": "datadev", "drive": "data", "bus": "scsi9.0", "scsi-id": 0, "lun": 0}' >/dev/null || fail "device_add"
saved() { get "/file?name=back.txt&data=y" 20 >/dev/null 2>&1 && ! grep -q volume-error <<<"$(console status 2>/dev/null)"; }
retry 30 saved || fail "том не ожил после возврата диска: $(grep -a 'volume\|blk' "$log" | tail -5)"
n=$(get "/count?from=1&to=$last")
((n == last)) || fail "после возврата диска потеряны строки: $n из $last"
echo "ok   диск тома вернули: том сохраняет снова без перезагрузки"
cp "$log" "$work/detached.log"

# Загрузка с томом; слот выпуска не читается — запускается образ.
HOST_PORT=$((to_port - 40))
port=$HOST_PORT
url=http://127.0.0.1:$port
app=http://127.0.0.1:$((port + 2))
echo "read 8192" >"$faults"
boot "$img"
wait_log "app\[[0-9]*\]: volume app listening" 180 || fail "с нечитаемым слотом образ не запустился: $(grep -av metrics: "$log" | grep -a 'release\|volume' | tail -5)"
grep -a "release: " "$log" | head -3 | sed 's/^/     /'
check=$(get /check 120) || fail "/check после отцепления: $check"
[[ $check == ok ]] || fail "integrity_check после отцепления: $check"
n=$(get "/count?from=1&to=$last")
((n == last)) || fail "после отцепления тома потеряны строки: $n из $last"
alive "загрузка с нечитаемым слотом"
echo "ok   слот не читается: загружен образ; $last строк, подтверждённых до отцепления тома, на месте"
rm -rf "$work"
echo "ok   machine-faults: система переживает отказы машины и гипервизора"
