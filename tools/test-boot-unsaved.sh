#!/usr/bin/env bash
# Машина, которой трудно помочь себе самой, в QEMU (фичи boot-save-test и
# memory-out-test):
#   - начало загрузки не записалось на том: цикл сбоев остался бы незамеченным,
#     поэтому программы ждут, причина видна, boot clear запускает их сразу;
#   - память для программ кончилась: новый сеанс SSH всё равно открывается и
#     выполняет команды.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
source tools/qemu-server.sh

mkdir -p out
work=$(mktemp -d out/test-boot-unsaved.XXXXXX)
keys=$(mktemp -d)
qemu=
cleanup() {
    [[ -z $qemu ]] || { kill "$qemu" 2>/dev/null || true; wait "$qemu" 2>/dev/null || true; }
    rm -rf "$keys"
}
trap cleanup EXIT
mkdir -p "$work/rootfs/bin" "$work/rootfs/app"
echo v1 >"$work/rootfs/app/version"
for k in host_ed25519 client; do ssh-keygen -q -t ed25519 -N "" -C "wsos-test-$k" -f "$keys/$k"; done
cp "$keys/client.pub" "$keys/authorized_keys"
gcc -Wall -Wextra -Werror -static -O2 userland/c/tiny-http.c -o "$work/rootfs/bin/tiny-http"
truncate -s 160M "$work/data.img"
cat >"$work/image.toml" <<'TOML'
volume = true

[program.app]
command = ["/bin/tiny-http", "app"]
profile = "unrestricted"
port = 3000
TOML
export WSOS_SSH_DIR=$keys ROOTFS=$work/rootfs MANIFEST=$work/image.toml MEMORY=512M TIMEOUT=300 \
    DATA_DISK=$work/data.img FEATURES=boot-save-test,memory-out-test
img=$work/wsos.img
OUT=$img tools/build.sh >"$work/build.txt" 2>&1 || { tail -20 "$work/build.txt" >&2; exit 1; }
console() {
    timeout 90 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
wait_log() { # ОБРАЗЕЦ СЕКУНД
    for ((i = 0; i < $2; i++)); do
        grep -aq "$1" "$log" && return 0
        sleep 1
    done
    return 1
}
shown() { grep -a "boot:\|ssh:\|apps:\|test:" "$log" | tail -15; }
start_server boot-unsaved "$img"
trap cleanup EXIT

wait_log "boot: WARNING: recovery mode: attempt 1 is not saved on the volume (error -5)" 60 || fail "отказ записи не замечен: $(shown)"
out=$(console boot) || fail "boot: $out"
grep -q "these counters are not saved on the data volume" <<<"$out" || fail "boot молчит о счётчике: $out"
grep -q "RECOVERY MODE" <<<"$out" || fail "boot: $out"
log_lacks "app\[[0-9]*\]:\|user: app\[" || fail "программа запущена без записи о загрузке: $(shown)"
# Том не принял и этот счётчик: программы запущены, но команда — отказ со словами.
out=$(console boot clear) && fail "boot clear без записи на том — успех: $out"
grep -q "not saved on the volume" <<<"$out" || fail "boot clear: $out"
wait_log "port 3000" 30 || fail "после boot clear программа не запущена: $(shown)"
echo "ok   начало загрузки не записано: программы ждут, причина видна, boot clear запускает их"

wait_log "memory-out-test: no frames are left for programs" 90 || fail "память не кончилась: $(shown)"
for i in 1 2 3; do
    out=$(console status) || fail "сеанс $i без памяти: $out; $(shown)"
    grep -q "app" <<<"$out" || fail "status без памяти: $out"
done
console ps >/dev/null || fail "ps без памяти"
log_lacks "cannot start the ssh process" || fail "процесс SSH не запускался: $(shown)"
echo "ok   памяти для программ нет: сеансы SSH открываются и отвечают"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
cp "$log" out/test-boot-unsaved-boot.log
rm -rf "$work"
echo "ok   boot-unsaved"
