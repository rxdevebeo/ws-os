#!/usr/bin/env bash
# Память между программами в QEMU (wsos_manifest::Manifest::memory_plan,
# kernel/src/apps.rs — check_memory, fair_pages): hog в двух экземплярах
# занимает всё, что дадут, соседняя app отвечает и фиксирует транзакции.
#   - без memory_mib: предел — доля машины, отказ по нему (user_memory_denied);
#   - ключи вместе больше памяти: отказ сверх гарантированной доли
#     (user_memory_unfair) раньше, чем память кончится у соседки.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip memory: нет $BUN"; exit 0; }
source tools/env.sh
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
source tools/qemu-server.sh
mkdir -p out
work=$(mktemp -d out/test-memory.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
# Без KVM hog занимает память в разы дольше.
slow=1
[[ ${WSOS_QEMU_ACCEL:-auto} != tcg && -w /dev/kvm ]] || slow=6
export ROOTFS=$rootfs MEMORY=2G CPU=max TIMEOUT=$((300 * slow)) APP_PORT=3000 DATA_DISK=$work/data.img
app=http://127.0.0.1:$((HOST_PORT + 2))

check() { # имя, манифест, метрика отказа
    local n=0 out before after
    rm -f "$DATA_DISK"
    truncate -s 160M "$DATA_DISK"
    export MANIFEST=$2
    start_server "$1"
    for ((i = 0; i < 120 * slow; i++)); do
        [[ $(curl --silent --max-time 10 "$app/init") == ok* ]] && break
        sleep 1
    done
    ((i < 120 * slow)) || fail "$1: app не запустилась"
    for ((i = 0; i < 120 * slow; i++)); do
        [[ $(metric "$3") -gt 0 ]] && break
        n=$((n + 1))
        out=$(curl --silent --max-time 20 "$app/insert?k=$n") && [[ $out == ok ]] || fail "$1: транзакция $n: $out"
        sleep 0.5
    done
    before=$(metric "$3")
    ((before > 0)) || fail "$1: hog не дошёл до отказа ($3)"
    for ((i = 0; i < 60; i++)); do
        n=$((n + 1))
        out=$(curl --silent --max-time 20 "$app/insert?k=$n") && [[ $out == ok ]] || fail "$1: транзакция $n под нехваткой памяти: $out"
    done
    after=$(metric "$3")
    [[ $(curl --silent --max-time 20 "$app/count") == "$n $n" ]] || fail "$1: потеряны транзакции"
    grep -qa " app\[[0-9]*\]: \(killed\|exited\)" "$log" && fail "$1: app упала"
    [[ $(metric frames_reserve_refused) == 0 ]] || fail "$1: память машины кончилась ($(metric frames_reserve_refused))"
    grep -q "EXCEPTION\|panicked" "$log" && fail "$1: ошибка в логе ядра"
    grep -a "no memory_mib\|memory limits of all\|hog: refused\|fair share of\|memory budget of" "$log" | head -6
    echo "ok   $1: app — $n транзакций, отказов hog $after"
}

(check memory manifests/memory.toml user_memory_denied)
sed -e 's/^instances = 2$/&\nmemory_mib = 1600/' -e 's/^file_locks = true$/&\nmemory_mib = 512/' \
    manifests/memory.toml >"$work/over.toml"
(check memory-over "$work/over.toml" user_memory_unfair)
