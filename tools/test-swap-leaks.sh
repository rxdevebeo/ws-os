#!/usr/bin/env bash
# Память ядра после многих подмен выпуска (kernel/src/swap.rs, apps.rs,
# forget_generation, tuning.rs, set_defaults) в QEMU: Bun, instances = 8.
# Два выпуска сменяют друг друга; после разогрева куча ядра от подмены к
# подмене не растёт, страниц и потоков у программ столько же. Кэш узлов тома
# не в счёт: он растёт до своего предела.
#   SWAPS     подмен в замере (24)
#   LEAK_MAX  байт кучи на подмену, не больше (1024)
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip swap-leaks: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
source tools/env.sh
source tools/qemu-server.sh

work=out/test-swap-leaks
keys=$work/ssh
secrets=$work/secrets
rm -rf "$work"
mkdir -p "$keys" "$secrets/release"
for k in host_ed25519 client; do ssh-keygen -q -t ed25519 -N "" -C "$k" -f "$keys/$k"; done
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
ssh-keygen -q -t ed25519 -N "" -C release -f "$work/release"
cp "$work/release.pub" "$secrets/release/ed25519.pub"
truncate -s 160M "$work/data.img"
truncate -s 400M "$work/releases.img"
for v in a b; do
    mkdir -p "$work/app-$v"
    echo "Bun.serve({ port: Number(process.env.PORT), fetch: () => new Response('$v') });" >"$work/app-$v/app.js"
    echo 'console.log("before");' >"$work/app-$v/before.js"
done
cat >"$work/m.toml" <<'TOML'
gateway_conns_per_ip = 64

volume = true

[program.app]
command = ["/bin/bun", "/app/app.js"]
profile = "bun"
port = 3000
instances = 8

[job.before]
command = ["/bin/bun", "/app/before.js"]
profile = "bun"
before = "app"
TOML
{ read -r base; read -r layer; } < <(tools/rootfs-layers.sh "$rootfs" "$work/app-a")
export ROOTFS=$layer BASE=$base SECRETS=$secrets MANIFEST=$work/m.toml MEMORY=4G CPU=max SMP=2 TIMEOUT=600 APP_PORT=3000 \
    DATA_DISK=$work/data.img RELEASE_DISK=$work/releases.img
start_server swap-leaks
trap 'rm -rf "$keys"; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
app=http://127.0.0.1:$((HOST_PORT + 2))
console() {
    timeout 300 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
for ((i = 0; i < 300; i++)); do
    curl --silent --fail --max-time 5 "$app/" >/dev/null && break
    sleep 1
done
((i < 300)) || fail "приложение не отвечает"
generation=0
swap() { # swap ВЕРСИЯ
    local out
    out=$(WSOS_SSH_KEY=$keys/client WSOS_SSH_PORT=$((HOST_PORT + 1)) WSOS_SSH_INSECURE=1 WSOS_RELEASE_KEY=$work/release \
        tools/wsos deploy wsos@127.0.0.1 --untested --manifest "$work/m.toml" --base "$base" --app "$work/app-$1" --live 2>&1) ||
        fail "подмена $generation: $out"
    out=$(console release confirm) || fail "release confirm: $out"
    [[ $(curl --silent --max-time 20 "$app/") == "$1" ]] || fail "после подмены отвечает не $1"
    for ((i = 0; i < 300; i++)); do
        grep -aq "swap: generation $generation freed" "$log" && break
        sleep 1
    done
    ((i < 300)) || fail "поколение $generation не освобождено"
    generation=$((generation + 1))
}
# Наименьшее из десяти: между запросами куча качается.
heap_least() {
    local least= v
    for _ in {1..10}; do
        v=$(($(metric heap_used) - $(metric vol_cache_bytes))) || fail "метрики не отвечают"
        [[ -n $least ]] && ((v >= least)) || least=$v
        sleep 1
    done
    echo "$least"
}
for _ in {1..3}; do swap b; swap a; done
heap=$(heap_least) pages=$(program_pages) threads=$(program_threads)
swaps=${SWAPS:-24}
for ((k = 0; k < swaps / 2; k++)); do
    swap b
    swap a
    echo "     поколение $generation: куча ядра $(heap_least)"
done
grown=$(($(heap_least) - heap))
echo "     куча ядра выросла на $grown Б за $swaps подмен ($((grown / swaps)) Б на подмену)"
((grown < swaps * ${LEAK_MAX:-1024})) || fail "куча ядра растёт с каждой подменой: $grown Б за $swaps"
now=$(program_threads)
((now <= threads + 8)) || fail "потоков у программ было $threads, стало $now"
now=$(program_pages)
((now * 10 <= pages * 12)) || fail "страниц у программ было $pages, стало $now"
echo "ok   swap-leaks: $swaps подмен, куча ядра $((grown / swaps)) Б на подмену"
