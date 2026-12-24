#!/usr/bin/env bash
# Настоящие PostgreSQL, MariaDB, RabbitMQ и Kafka (три брокера) за частной
# сетью в QEMU: tools/backends/scenario.py — обрыв, потеря кадров, сбой и
# перезапуск баз и брокеров, перевыбор лидера Kafka, исчерпание
# kernel_heap_kib, волна переподключений четырёх экземпляров, простой.
#   BACKENDS_ROOT  распакованные пакеты Ubuntu 24.04 (postgresql-16,
#                  mariadb-server, rabbitmq-server, openjdk-21-jre-headless) и
#                  opt/kafka_*; по умолчанию ~/.cache/wsos/backends/root. Нет
#                  каталога и самих служб — сценарий пропускается
#   STEPS, IDLE    части сценария и длина простоя (75 с)
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/log.sh
source tools/env.sh
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
BUN=${BUN:-$cache/bun-musl/bun-linux-x64-musl/bun}
BACKENDS_ROOT=${BACKENDS_ROOT-$cache/backends/root}
[[ -x $BUN ]] || { echo "skip backends: нет $BUN"; exit 0; }
[[ -d $BACKENDS_ROOT || -x /usr/lib/postgresql/16/bin/postgres ]] || { echo "skip backends: нет PostgreSQL ($BACKENDS_ROOT)"; exit 0; }
[[ ! -d $BACKENDS_ROOT ]] || export ROOT=$BACKENDS_ROOT
export HOST_PORT=${HOST_PORT:-19880} FIRMWARE=${FIRMWARE:-bios}
app=$((HOST_PORT + 2)) wave=$((HOST_PORT + 3)) qmp=$((HOST_PORT + 4)) tight=$((HOST_PORT + 5))
work=$PWD/out/test-backends log=$PWD/out/test-backends.log
backends=(env DATA="$work/data" PUBLIC=10.7.0.1 bash tools/backends/backends.sh)
qemu=
trap 'kill ${qemu:-} 2>/dev/null || true; "${backends[@]}" kill >/dev/null 2>&1 || true; rm -rf "$work/data"' EXIT
fail() { echo "FAIL backends: $*, лог: $log"; exit 1; }
rm -rf "$work"
mkdir -p "$work/ssh"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$work/ssh/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$work/ssh/client"
cp "$work/ssh/client.pub" "$work/ssh/authorized_keys"

# Службы и образ — одновременно.
("${backends[@]}" init && "${backends[@]}" start && "${backends[@]}" topic stand 3) >"$work/backends.log" 2>&1 &
services=$!
root=$cache/dl-musl/root pkgs=$cache/npm-backends
mkdir -p "$pkgs"
cp tools/backends/{package.json,bun.lock} "$pkgs/"
BUN_INSTALL_CACHE_DIR=$cache/npm-cache "$root/lib/ld-musl-x86_64.so.1" --library-path "$root/usr/lib:$root/lib" \
    "$BUN" install --cwd="$pkgs" --frozen-lockfile --ignore-scripts --os=linux --cpu=x64 --libc=musl >"$work/install.log" 2>&1 ||
    fail "установка пакетов: $(tail -3 "$work/install.log")"
ROOTFS=$(BUN=$BUN NODE_MODULES=$pkgs/node_modules ROOTFS=$WSOS_TARGET_DIR/rootfs-backends tools/bun-rootfs.sh)
export ROOTFS
MANIFEST=manifests/backends.toml WSOS_SSH_DIR=$work/ssh WSOS_TEST_ROUTES=1 WSOS_TRUST_GATEWAY=1 OUT=$work/wsos.img \
    tools/build.sh >"$work/build.log" 2>&1 || fail "сборка: $(tail -5 "$work/build.log")"
wait "$services" || fail "службы: $(tail -3 "$work/backends.log")"

# Частный адаптер — через концентратор: выключенная сторона базы (n1) теряет
# кадры молча, а выключенный адаптер (nic1) виден ядру как обрыв.
fwd=
for p in "$HOST_PORT-10.0.2.15:8080" "$((HOST_PORT + 1))-10.0.2.15:22" "$app-10.0.2.15:3000" "$wave-10.0.2.15:3010" "$tight-10.0.2.15:3020"; do
    fwd+=",hostfwd=tcp:127.0.0.1:$p"
done
NETDEV="user,id=n0$fwd" QMP_PORT=$qmp IMG=$work/wsos.img MEMORY=6G SMP=${SMP:-4} CPU=max tools/qemu.sh \
    -netdev "user,id=n1,net=10.7.0.0/24,host=10.7.0.1,dhcpstart=10.7.0.50" \
    -netdev hubport,id=h1,hubid=1,netdev=n1 -netdev hubport,id=h2,hubid=1 \
    -device virtio-net-pci,netdev=h2,id=nic1,mac=52:54:00:07:00:02 </dev/null >"$log" 2>&1 &
qemu=$!
# Шесть Bun разом: на занятом компьютере под эмуляцией — минуты, и до конца
# запуска драйверам не хватает процессора на свои сроки.
for ((i = 0; ; i++)); do
    [[ $(grep -ac "backends listening" "$log") -lt 6 ]] || break
    kill -0 "$qemu" 2>/dev/null || fail "QEMU завершился: $(tail -5 "$log")"
    ((i < 600)) || fail "программы не запустились за 10 минут"
    sleep 1
done
# Журнал — консолью: последовательный порт под нагрузкой отстаёт на минуты и
# теряет строки (`dropped N lines`).
console="timeout 60 ssh -F /dev/null -p $((HOST_PORT + 1)) -i $work/ssh/client -o IdentitiesOnly=yes -o BatchMode=yes \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=20 wsos@127.0.0.1"
link() { echo "python3 -I tools/qmp.py 127.0.0.1:$qmp set_link '{\"name\": \"$1\", \"up\": $2}'"; }
python3 -I tools/backends/scenario.py --app "http://127.0.0.1:$app" --wave "http://127.0.0.1:$wave" --tight "http://127.0.0.1:$tight" \
    --backends "${backends[*]}" --cut "$(link nic1 false)" --mend "$(link nic1 true)" --hole "$(link n1 false)" --fill "$(link n1 true)" \
    --log "$console log 2000" --console "$console" --idle "${IDLE:-75}" ${STEPS:+--steps "$STEPS"} || fail "сценарий"
log_lacks "EXCEPTION\|panic" || fail "ошибка в логе ядра"
echo "ok   backends"
