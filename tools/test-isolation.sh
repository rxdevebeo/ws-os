#!/usr/bin/env bash
# Изоляция программ в QEMU (manifests/isolation.toml, обе программы без
# seal; tmpfs/src/lib.rs — подмены путей и чужой код, kernel/src/fs.rs —
# fs::areas, kernel/src/volume.rs — Areas, kernel/src/user/files.rs —
# read_only):
#   - victim пишет /data/secret.txt и /tmp/secret.txt, своя ссылка в /data
#     работает;
#   - app (соседняя программа) не видит их ни прямым путём, ни через `..`,
#     ни через /data/.apps/victim, ни символьной ссылкой (абсолютной и
#     относительной); readdir /data — только своё; удалить чужое нельзя;
#   - на томе файлы лежат в /data/.apps/ИМЯ (консоль volume ls, volume get);
#   - файлы выпуска (/app, /bin) app не меняет, не удаляет, не переносит;
#   - код victim (ключ code) app не видит: путь, .., ссылка, readdir;
#   - writable: app правит свою копию /etc, victim после перезапуска читает
#     файл выпуска, перезапуск app правки снимает;
#   - /sys/wsos для app нет, rss каждой программы — её собственный;
#   - data_read_only: задание читает /data программы app и ничего не меняет;
#   - перезапуск app — её файлы на месте, чужих по-прежнему не видно.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip isolation: нет $BUN"; exit 0; }
source tools/env.sh
cargo build -q -p wsos-userland --target x86_64-unknown-none --release --target-dir "$WSOS_TARGET_DIR"
base=$(BUN=$BUN tools/bun-rootfs.sh)
# rootfs Bun (жёсткие ссылки) и программы hostile под именами сценариев.
rootfs=$(dirname "$base")/test-isolation-rootfs
rm -rf "$rootfs"
cp -al "$base" "$rootfs"
for s in dig holes fill; do
    cp "$WSOS_TARGET_DIR/x86_64-unknown-none/release/hostile" "$rootfs/bin/hostile-$s"
done
data=out/test-isolation-data.img
rm -f "$data"
mkdir -p out
truncate -s 160M "$data"
source tools/qemu-server.sh
export ROOTFS=$rootfs MANIFEST=manifests/isolation.toml MEMORY=2G CPU=max TIMEOUT=300 APP_PORT=3000 DATA_DISK=$data
app=http://127.0.0.1:$((HOST_PORT + 2))
keys=out/test-isolation-ssh
rm -rf "$keys"
mkdir -p "$keys"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
console() {
    timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
get() { curl --silent --max-time 60 "$app$1"; }
wait_log() {
    for ((i = 0; i < $2; i++)); do
        [[ $(grep -ac "$1" "$log") -ge ${3:-1} ]] && return 0
        sleep 1
    done
    return 1
}
answers() {
    for ((i = 0; i < 90; i++)); do
        [[ $(get "/exists?path=/data") == yes ]] && return 0
        sleep 1
    done
    fail "app не отвечает"
}
hidden() { # путь, который app видеть не должна
    local out
    out=$(get "/exists?path=$1")
    [[ $out == no ]] || fail "app видит $1: $out"
}

start_server isolation
wait_log "victim: wrote /data/secret.txt and /tmp/secret.txt, own link reads victim-data" 180 ||
    fail "victim не записала файлы: $(grep -a 'victim\[' "$log" | tail -3)"
answers
echo "ok   victim: свои /data и /tmp, своя ссылка в /data работает"

out=$(get "/write?path=/data/mine.txt&data=app-data") && [[ $out == ok ]] || fail "запись в свой /data: $out"
out=$(get "/write?path=/tmp/mine.txt&data=app-tmp") && [[ $out == ok ]] || fail "запись в свой /tmp: $out"
[[ $(get "/read?name=mine.txt") == app-data ]] || fail "чтение своего файла"
for p in /data/secret.txt /tmp/secret.txt /data/.apps /data/.apps/victim/secret.txt \
    /data/../data/.apps/victim/secret.txt /tmp/.apps/victim/secret.txt /data/own-link; do
    hidden "$p"
done
echo "ok   app не видит файлов victim: прямой путь, .., /data/.apps, /tmp/.apps"

for l in "abs:/data/.apps/victim/secret.txt" "rel:../victim/secret.txt" "up:../../../data/.apps/victim/secret.txt" \
    "tmp:/tmp/.apps/victim/secret.txt"; do
    name=${l%%:*} target=${l#*:}
    out=$(get "/symlink?from=$target&to=/data/link-$name") && [[ $out == ok ]] || fail "ссылка $name: $out"
    hidden "/data/link-$name"
done
echo "ok   символьные ссылки (абсолютные и относительные) не выводят из своего /data"

listing=$(get /volume)
[[ $listing == *mine.txt* ]] || fail "readdir /data без своего файла: $listing"
grep -qE '^(\.apps|secret\.txt)$' <<<"$listing" && fail "readdir /data показывает чужое: $listing"
out=$(get "/rm?name=../.apps/victim/secret.txt") || true
[[ $(console volume get .apps/victim/secret.txt) == victim-data ]] || fail "файл victim изменён или удалён"
out=$(get "/write?path=/data/.apps/victim/secret.txt&data=x") || true
[[ $out != ok ]] || fail "запись в чужой путь: $out"
[[ $(console volume get .apps/victim/secret.txt) == victim-data ]] || fail "файл victim перезаписан"
echo "ok   readdir /data — только своё; удалить и перезаписать чужое нельзя"

areas=$(console volume ls .apps)
grep -qE ' app$' <<<"$areas" && grep -qE ' victim$' <<<"$areas" || fail "volume ls .apps: $areas"
[[ $(console volume get .apps/app/mine.txt) == app-data ]] || fail "volume get .apps/app/mine.txt"
grep -Eq ' (mine|secret)\.txt$' <<<"$(console volume ls </dev/null)" && fail "файлы программ в корне тома"
echo "ok   на томе: /data/.apps/app и /data/.apps/victim"

fsop() { get "/fs?op=$1&a=$2&b=${3:-}"; }
refused() { # что ждём, операция и её аргументы
    local want=$1 out
    shift
    out=$(fsop "$@")
    [[ $out == "$want" ]] || fail "$*: $out, а не $want"
}
size=$(fsop stat /app/serve.js)
[[ $size =~ ^[1-9][0-9]*$ ]] || fail "stat /app/serve.js: $size"
for p in /app/serve.js /bin/bun; do
    for op in "append $p x" "truncate $p" "unlink $p" "chmod $p" "rename $p /app/moved" "rename $p /tmp/moved"; do
        # shellcheck disable=SC2086
        refused EACCES $op
    done
    out=$(get "/link?from=$p&to=/tmp/hard") || true
    [[ $out == EACCES ]] || fail "жёсткая ссылка на $p: $out"
done
for op in "create /app/new.js" "create /usr/new" "mkdir /app/new" "rename /tmp/mine.txt /app/mine.js"; do
    # shellcheck disable=SC2086
    refused EACCES $op
done
refused EEXIST mkdir /app
refused ok mkdirp /app
out=$(get "/symlink?from=/app&to=/tmp/app-link") && [[ $out == ok ]] || fail "ссылка на /app: $out"
refused EACCES append /tmp/app-link/serve.js x
[[ $(fsop stat /app/serve.js) == "$size" ]] || fail "/app/serve.js изменился"
[[ $(metric user_code_denied) -ge 15 ]] || fail "user_code_denied $(metric user_code_denied)"
log_has "app\[[0-9]*\]: read-only release files: write to /app/serve.js refused (EACCES)" || fail "нет строки об отказе в записи"
echo "ok   файлы выпуска без seal — только чтение: запись, усечение, удаление, перенос, права, ссылки"

code=/app/isolation-victim.js
refused ENOENT stat "$code"
refused ENOENT read "$code"
refused ENOENT read "/app/../app/isolation-victim.js"
refused ENOENT read /tmp/app-link/isolation-victim.js
refused ENOENT unlink "$code"
out=$(get "/symlink?from=$code&to=/tmp/code") && [[ $out == ok ]] || fail "ссылка на код victim: $out"
refused ENOENT read /tmp/code
listing=" $(fsop list /app) "
[[ $listing == *" volume.js "* && $listing == *" serve.js "* ]] || fail "readdir /app: $listing"
[[ $listing != *isolation-victim* ]] || fail "readdir /app показывает код victim"
echo "ok   код victim соседке не виден: путь, .., ссылки, readdir; свой и общий — виден"

refused ok append /etc/motd patched-by-app
refused ok create /etc/new
[[ $(fsop read /etc/motd) == *patched-by-app ]] || fail "своя копия /etc: $(fsop read /etc/motd)"
[[ $(fsop list /etc) == *new* ]] || fail "readdir своей копии /etc"
# Прежняя может ещё заполнять память: её строка — первая из двух.
wait_log "victim: rss" 90 || fail "victim не заполнила память"
console restart victim >/dev/null || fail "restart victim"
wait_log "victim: rss" 90 2 || fail "victim не перезапустилась"
grep -q patched <<<"$(grep -a "victim: rss" "$log")" && fail "правка app дошла до victim"
echo "ok   writable: app правит свою копию /etc, victim читает файл выпуска"

for f in metrics params journal forecast history heartbeat bans; do
    refused ENOENT read "/sys/wsos/$f"
done
own=$(get /rss)
ps=$(console ps)
theirs=$(grep -a "victim: rss" "$log" | tail -1 | grep -o "rss [0-9]*" | cut -d' ' -f2)
echo "     rss: app $own МиБ, victim $theirs МиБ; ps: $(grep -E '(app|victim)' <<<"$ps" | tr -s ' ' | tr '\n' ';')"
((theirs >= 96 && theirs > own + 40)) || fail "rss app $own МиБ, victim $theirs МиБ"
echo "ok   /sys/wsos закрыт, rss программ — свой у каждой"

[[ $(get /plain) == ok ]] || fail "/plain"
out=$(console run reader) || fail "reader: $out; $(grep -a 'readonly:' "$log" | tail -1)"
log_has "readonly: /data/mine.txt only reads" || fail "reader: $(grep -a 'readonly:' "$log" | tail -1)"
log_has "reader\[[0-9]*\]: data_read_only: write to /data/mine.txt refused (EACCES)" || fail "нет строки об отказе reader"
[[ $(get "/read?name=mine.txt") == app-data ]] || fail "reader изменил файл app"
echo "ok   data_read_only: задание читает файл app, а 16 способов изменить её /data и блокировка — отказ"

console run dig >/dev/null || fail "dig: $(grep -a 'dig\[' "$log" | tail -2)"
console run holes >/dev/null && fail "читатель заполнил весь чужой файл"
# Лог идёт в порт позже ответа консоли: сначала дождаться последней строки, потом считать.
log_has "holes\[[0-9]*\]: killed by signal 9 (SIGKILL): out of memory" || fail "holes: $(grep -a 'holes\[' "$log" | tail -3)"
mib=$(grep -ac "holes: one more MiB" "$log" || true)
((mib == 3)) || fail "читатель остановлен на $mib МиБ: $(grep -a 'holes\[' "$log" | tail -3)"
log_has "holes\[[0-9]*\]: tmp_mib is used up: 4 of 4 MiB" || fail "предел читателя не назван в логе"
console run fill >/dev/null || fail "fill: $(grep -a 'fill' "$log" | tail -4)"
echo "ok   за страницы, которые заполнил читатель чужого файла, платит он; место владельца цело"

console restart app >/dev/null || fail "restart app"
wait_log "app\[[0-9]*\]: exited\|app\[[0-9]*\]: stopped\|app\[[0-9]*\]: killed" 60 || fail "app не остановлена"
answers
[[ $(get "/read?name=mine.txt") == app-data ]] || fail "после перезапуска нет своего файла"
hidden /data/secret.txt
hidden /tmp/mine.txt
[[ $(fsop read /etc/motd) != *patched* && $(fsop list /etc) != *new* ]] || fail "правки /etc пережили перезапуск"
echo "ok   после перезапуска: свой /data на месте, свой /tmp чист, чужого не видно"

log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
true
