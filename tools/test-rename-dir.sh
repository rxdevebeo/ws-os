#!/usr/bin/env bash
# Перенос каталога с тысячами имён в /files и /db (QEMU,
# manifests/rename-dir.toml): проходит (раньше больше 8192 имён — EXDEV), имена
# не обходит, правила замены прежние, после сброса машины всё на новом месте.
#   NAMES  имён в каталоге (12000)
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip rename-dir: нет $BUN"; exit 0; }
source tools/env.sh
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
mkdir -p out
names=${NAMES:-12000}
for d in 1 2; do
    rm -f "out/test-rename-dir-$d.img"
    truncate -s 256M "out/test-rename-dir-$d.img"
done
keys=out/test-rename-dir-ssh
rm -rf "$keys"
mkdir -p "$keys"
for k in host_ed25519 client; do ssh-keygen -q -t ed25519 -N "" -C "wsos-test-$k" -f "$keys/$k"; done
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
source tools/qemu-server.sh
export ROOTFS=$rootfs MANIFEST=manifests/rename-dir.toml MEMORY=2G PROFILE=${PROFILE:-release} CPU=max SMP=2 TIMEOUT=900 \
    APP_PORT=3000 DATA_DISK=out/test-rename-dir-1.img FILES_DISK=out/test-rename-dir-2.img
app=http://127.0.0.1:$((HOST_PORT + 2))
get() { curl --silent --show-error --fail-with-body --max-time 400 "$app$1"; }
console() {
    timeout 120 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
up() {
    start_server rename-dir
    trap 'kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
    for ((i = 0; i < 180; i++)); do
        [[ $(get / 2>/dev/null) == rename-dir ]] && return
        sleep 1
    done
    fail "программа не запустилась: $(tail -4 "$log")"
}
up
for dir in /files /db; do
    # Частями: ответа шлюз ждёт минуту.
    for ((i = 0; i < names; i = end)); do
        end=$((i + 1000 < names ? i + 1000 : names))
        out=$(get "/make?dir=$dir&from=$i&n=$end") || fail "$dir, имена с $i: $out"
        [[ $out == "$end ok" ]] || fail "$dir: имена не заведены: $out"
    done
    out=$(get "/move?dir=$dir") || fail "$dir: $out"
    [[ $out == "ok "* ]] || fail "$dir: $out"
    read -r _ median most <<<"$out"
    # Обход 12000 имён занимал бы в эмуляции десятки миллисекунд.
    awk -v m="$median" 'BEGIN { exit !(m < 10) }' || fail "$dir: перенос идёт $median мс: обходит имена?"
    out=$(get "/check?dir=$dir&n=$names") || fail "$dir: $out"
    [[ $out == ok ]] || fail "$dir после переноса: $out"
    echo "ok   $dir: каталог с $names именами переносится за $median мс (наибольшее $most), правила прежние"
done
sleep 8 # фиксация обоих хранилищ
kill -9 "$qemu"
wait "$qemu" 2>/dev/null || true
up
for dir in /files /db; do
    out=$(get "/check?dir=$dir&n=$names") || fail "$dir: $out"
    [[ $out == ok ]] || fail "$dir после сброса: $out"
done
# Список читается порциями: ни одно имя не пропущено и не названо дважды.
# Сверх заведённых — каталоги app, in, new и sub.
want=$((names + 4))
console files list >out/test-rename-dir.list || fail "files list: $(tail -2 out/test-rename-dir.list)"
[[ $(tail -1 out/test-rename-dir.list) == "end $want" && $(cut -d' ' -f4 out/test-rename-dir.list | grep . | sort -u | wc -l) == "$want" ]] ||
    fail "files list: ждали $want имён, конец: $(tail -1 out/test-rename-dir.list)"
for store in files db; do
    out=$(console "$store") || fail "$store: $out"
    grep -q "app: $((want - 1)) names" <<<"$out" || fail "$store: счёт имён: $out"
done
echo "ok   список и счёт имён после загрузки верны"
log_lacks "EXCEPTION\|panicked\|damaged" || fail "ошибка в логе ядра"
echo "ok   после сброса машины имена на новом месте"
