#!/usr/bin/env bash
# WebAssembly на WS-OS в QEMU под профилем native (manifests/wasm.toml), два
# ядра, под печатью: HTTP-компонент WASI в wasmtime (tools/wasm/app.sh).
#   - журнал с fdatasync в /data (это /db программы), новый экземпляр на
#     каждый запрос, файлы вне /data не видны;
#   - бесконечный цикл, память сверх предела и выход за границу массива
#     обрывают один запрос: соседние отвечают, процесс тот же;
#   - restart с консоли: программа останавливается и поднимается снова;
#   - сброс машины: записи на месте.
# Вызовов вне профиля быть не должно. Нужны tools/fetch-native.sh и цель Rust
# wasm32-wasip2; без них тест пропускается. Первая сборка wasmtime — минуты.
set -euo pipefail
cd "$(dirname "$0")/.."
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
[[ -x $cache/dl-native/bin/musl-gcc ]] || { echo "skip wasm: нет musl-gcc (tools/fetch-native.sh)"; exit 0; }
rustup target list --installed | grep -qx wasm32-wasip2 || { echo "skip wasm: нет цели Rust (rustup target add wasm32-wasip2)"; exit 0; }
source tools/qemu-server.sh
mkdir -p out
built=$(tools/wasm/app.sh)
rootfs=${WSOS_TARGET_DIR:-$cache/target}/rootfs-wasm
rm -rf "$rootfs"
mkdir -p "$rootfs"/{bin,etc,tmp,app}
cp -L "$built/wasmtime" "$rootfs/bin/"
cp "$built/app.cwasm" "$rootfs/app/"
tools/base-id.sh "$rootfs"
keys=$(mktemp -d)
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
slow=1
[[ ${WSOS_QEMU_ACCEL:-auto} != tcg && -w /dev/kvm ]] || slow=6
disk=out/test-wasm-db.img
export ROOTFS=$rootfs MANIFEST=manifests/wasm.toml MEMORY=${MEMORY:-1G} SMP=${SMP:-2} CPU=max \
    TIMEOUT=$((120 * slow)) APP_PORT=3000 FILES_DISK=$disk MACHINE=q35 WSOS_RESTART=1 WSOS_SSH_DIR=$keys
app=http://127.0.0.1:$((HOST_PORT + 2))
said() { tr -d '\r' <"$log" | grep -a "$1" | tail -"${2:-6}"; }
get() { curl -sS --fail-with-body --max-time $((30 * slow)) "$@"; }
code() { curl -s -o /dev/null -w '%{http_code}' --max-time $((30 * slow)) "$app/$1"; }
wait_http() {
    for ((i = 0; i < 60 * slow; i++)); do
        [[ $(code healthz) != 200 ]] || return 0
        ! grep -aq "outside profile" "$log" || break
        sleep 1
    done
    fail "wasm не отвечает: $(said wasm 8)"
}
clean_log() {
    # «panicked» в stderr — отказ самого модуля (/trap), его и проверяем.
    ! tr -d '\r' <"$log" | grep -av "stderr \[" | grep -a "outside profile\|killed\|EXCEPTION\|panic\|exited with code [1-9]" | head -5 | grep . ||
        fail "в логе: вызов вне профиля, падение программы или ошибка ядра"
    [[ $(metric user_syscall_denied) == 0 ]] || fail "user_syscall_denied = $(metric user_syscall_denied)"
}
sealed() {
    for ((i = 0; i < 30 * slow; i++)); do
        ! grep -aq "wasm\[[0-9]*\]: listening: sealed" "$log" || return 0
        sleep 1
    done
    fail "wasm не запечатан: $(said wasm 4)"
}
rm -f "$disk"
truncate -s 1G "$disk"
start_server wasm
wait_http
sealed
for i in $(seq 20); do get -o /dev/null -d "заметка $i" "$app/notes" || fail "запись $i: $(said wasm)"; done
[[ $(get "$app/notes" | wc -l) == 20 && $(get "$app/notes" | tail -1) == "заметка 20" ]] || fail "чтение: $(get "$app/notes" | tail -2)"
[[ $(get "$app/count")$(get "$app/count") == 11 ]] || fail "память экземпляра пережила запрос"
[[ $(get "$app/escape") == denied ]] || fail "модуль открыл файл вне /data"
[[ $(get "$app/cpu?n=100000") == 9592 ]] || fail "счёт"
echo "ok   wasm: 20 записей в /data, новый экземпляр на запрос, файлы вне /data закрыты; под печатью"

started=$(grep -ac "wasm\[[0-9]*\]: started" "$log")
code spin >out/test-wasm-spin &
spin=$!
sleep 1
for _ in $(seq 5); do [[ $(get "$app/count") == 1 ]] || fail "сосед бесконечного цикла не ответил"; done
kill -0 "$spin" 2>/dev/null || fail "бесконечный цикл кончился раньше соседних запросов"
wait "$spin"
[[ $(cat out/test-wasm-spin) == 500 ]] || fail "бесконечный цикл: код $(cat out/test-wasm-spin)"
[[ $(code grow) == 500 ]] || fail "память сверх предела: код не 500"
[[ $(code trap) == 500 ]] || fail "выход за границу: код не 500"
[[ $(code healthz) == 200 && $(grep -ac "wasm\[[0-9]*\]: started" "$log") == "$started" ]] || fail "программа перезапускалась"
echo "ok   wasm: цикл, лишняя память и выход за границу обрывают один запрос, процесс тот же"
clean_log

timeout $((60 * slow)) ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "restart wasm" </dev/null |
    grep -q restarting || fail "restart не принят"
for ((i = 0; i < 60 * slow; i++)); do ! grep -aq "restart wasm: done\|WARNING: restart wasm" "$log" || break; sleep 1; done
grep -aq "restart wasm: done" "$log" || fail "restart не закончился: $(said 'restart wasm' 4)"
wait_http
! grep -aq "outside profile\|killed after" "$log" || fail "restart: $(said wasm 6)"
echo "ok   wasm: restart с консоли, снова отвечает"
kill -9 "$qemu"
wait "$qemu" 2>/dev/null || true
cp "$log" "$log.boot1"
start_server wasm out/test-wasm.img
wait_http
[[ $(get "$app/notes" | wc -l) == 20 ]] || fail "записи после сброса: $(get "$app/notes" | wc -l)"
get -o /dev/null -d "после сброса" "$app/notes" || fail "запись после сброса"
clean_log
echo "ok   wasm: после сброса машины записи на месте; вне профиля 0, тихих ENOSYS $(metric user_syscall_quiet)"
kill "$qemu"
wait "$qemu" 2>/dev/null || true
rm -rf "$keys"
