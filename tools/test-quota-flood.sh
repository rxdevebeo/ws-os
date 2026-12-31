#!/usr/bin/env bash
# Программа с огромным data_files плодит мелкие файлы, пока ядро не откажет
# (manifests/quota.toml): предел имён её не остановит, кончается куча ядра
# или память под файлы. `fill` — то же одним растущим файлом: data_mib больше
# этой памяти.
# Ядро живо, соседняя база всё это время фиксирует транзакции, после сброса
# её строки на месте.
# После потока файлов программа трижды переписывает их все: фиксация и тогда
# умещается в кучу.
# `empty` — поток пустых файлов: кончается куча, а не память под файлы.
#   tools/test-quota-flood.sh [flood|fill|empty]
set -euo pipefail
cd "$(dirname "$0")/.."
what=${1:-flood}
[[ $what =~ ^(flood|fill|empty)$ ]] || { echo "нет случая $what: flood, fill, empty" >&2; exit 2; }
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip quota-flood: нет $BUN"; exit 0; }
source tools/env.sh
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
data=out/test-quota-flood-data.img
rm -f "$data"
mkdir -p out
truncate -s 4G "$data"
source tools/qemu-server.sh
manifest=out/test-quota-flood.toml
sed '/^\[program.small\]/,/^data_files/ { s/^data_mib = .*/data_mib = 400/; s/^data_files = .*/data_files = 1000000/ }' manifests/quota.toml >"$manifest"
grep -q "data_files = 1000000" "$manifest" || fail "предел small не поднят"
export ROOTFS=$rootfs MANIFEST=$manifest MEMORY=${MEMORY:-1G} PROFILE=${PROFILE:-release} CPU=max TIMEOUT=900 APP_PORT=3000 DATA_DISK=$data QEMU_REBOOT=1
app=http://127.0.0.1:$((HOST_PORT + 2))
get() { curl --silent --show-error --fail-with-body --max-time "${2:-60}" "$app$1"; }
say() { grep -a "commit of\|commit failed\|panicked\|used up\|flood" "$log" | grep -av metrics: | tail -"${1:-6}" | cut -c1-200; }
phase() { get "/set?who=small&do=$1" >/dev/null || fail "фаза $1"; }
ready() {
    for ((i = 0; i < 180; i++)); do
        get /rows 10 >/dev/null 2>&1 && return 0
        sleep 1
    done
    fail "база не отвечает: $(tail -3 "$log")"
}
alive() { grep -aq "panicked at" "$log" && fail "ядро упало: $(grep -a "panicked at" "$log" | head -1)"; return 0; }
start_server quota-flood
ready
phase $what
for ((n = 0; n < 80; n++)); do
    alive
    out=$(get "/lat?s=5&gap=20" 90) || { alive; fail "база рядом с потоком файлов: $out; $(say)"; }
    grep -aq "quota-small: $what stopped" "$log" && break
done
log_has "quota-small: $what stopped" || fail "$what не остановлен: $(say)"
stopped=$(grep -ao "$what stopped.*" "$log" | tail -1 | tr -d '\r')
[[ $stopped == *ENOSPC* || $stopped == *ENOMEM* ]] || fail "$stopped"
out=$(get "/lat?s=10&gap=20" 90) || { alive; fail "база после отказа соседу: $out; $(say)"; }
alive
log_lacks "commit failed" || fail "фиксации отказывали: $(say)"
if [[ $what == empty ]]; then
    log_has "small\[[0-9]*\]: the kernel heap of this machine is used up" || fail "причина отказа не названа: $(grep -a "small\[" "$log" | tail -4 | cut -c1-200)"
fi
echo "ok   $stopped; база пишет: $out"
if [[ $what != fill ]]; then
    phase rewrite
    for ((n = 0; n < 80; n++)); do
        alive
        out=$(get "/lat?s=5&gap=20" 90) || { alive; fail "база рядом с перезаписью файлов: $out; $(say)"; }
        grep -aq "quota-small: rewrite stopped" "$log" && break
    done
    log_has "quota-small: rewrite stopped" || fail "перезапись не закончилась: $(say)"
    [[ $(grep -ao "rewrite stopped.*" "$log" | tail -1) == *": ok"* ]] || fail "перезапись старых файлов: $(say)"
    out=$(get "/lat?s=10&gap=20" 90) || { alive; fail "база после перезаписи: $out; $(say)"; }
    alive
    log_lacks "commit failed" || fail "фиксации при перезаписи отказывали: $(say)"
    echo "ok   $(grep -ao "rewrite stopped.*" "$log" | tail -1 | tr -d '\r'); база пишет: $out"
fi
rows=$(get /rows)
qmp system_reset >/dev/null || fail "сброс"
sleep 3
ready
after=$(get /rows)
[[ ${after%% *} -ge ${rows%% *} ]] || fail "после сброса строк $after вместо $rows"
alive
echo "ok   после сброса строки базы на месте: $after"
