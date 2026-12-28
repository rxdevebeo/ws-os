#!/usr/bin/env bash
# Сигнал о долгой нагрузке и о редких, но постоянных падениях
# (manifests/load-signal.toml), QEMU со сборкой FEATURES=short-trial: окно
# нагрузки — минута вместо часа, падений за сутки — 7 вместо 20.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip load-signal: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
source tools/env.sh
export WSOS_RESTART=1
source tools/qemu-server.sh
export ROOTFS=$rootfs MANIFEST=manifests/load-signal.toml MEMORY=3G CPU=max SMP=2 TIMEOUT=500 FEATURES=short-trial
start_server load-signal
trap 'kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
wait_log() {
    for ((i = 0; i < $2; i++)); do
        grep -aq "$1" "$log" && return 0
        sleep 1
    done
    fail "нет «$1»: $(grep -a "busy\|faller" "$log" | tail -4)"
}
wait_log "WARNING: busy: [0-9]*% of its CPU quota on average over 1 min (cpu_percent 50)" 200
echo "ok   $(grep -ao "busy: [0-9]*% of its CPU quota[^(]*" "$log" | head -1)"
wait_log "WARNING: faller: 7 crashes in 24 hours" 300
wait_log "WARNING: faller is in a crash loop" 5
log_lacks "WARNING: calm: [0-9]*% of its CPU" || fail "сигнал о calm"
[[ $(grep -ac "busy: [0-9]*% of its CPU quota" "$log") == 1 ]] || fail "сигнал о busy повторяется"
[[ $(grep -ac "crashes in 24 hours" "$log") == 1 ]] || fail "сигнал о падениях повторяется"
echo "ok   7 падений за сутки — сигнал один"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"

# Перезагрузка счёт за сутки не обнуляет: он на томе.
kill -9 "$qemu"
wait "$qemu" 2>/dev/null || true
data=out/test-load-signal-data.img
manifest=out/test-load-signal.toml
rm -f "$data"
truncate -s 256M "$data"
{ echo "volume = true"; cat manifests/load-signal.toml; } >"$manifest"
export MANIFEST=$manifest DATA_DISK=$data
falls() { grep -ac "faller\[[0-9]*\]: exited with code" "$log" || true; }
start_server load-signal
trap 'kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
for ((i = 0; i < 200 && $(falls) < 4; i++)); do sleep 1; done
sleep 2 # запись на том
before=$(falls)
((before >= 4 && before < 7)) || fail "падений до сброса: $before (ждали 4–6)"
kill -9 "$qemu"
wait "$qemu" 2>/dev/null || true
start_server load-signal
trap 'kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
wait_log "WARNING: faller: 7 crashes in 24 hours" 200
# Лог отстаёт от событий: строка о следующем падении может уже быть.
((before + $(falls) <= 8)) || fail "сигнал позже седьмого падения: $before до сброса, $(falls) после"
echo "ok   сброс машины счёт за сутки не обнулил: $before падений до него, сигнал — после $(falls)-го"
