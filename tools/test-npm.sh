#!/usr/bin/env bash
# Нативные модули npm (файлы .node) в QEMU, обычный профиль bun
# (manifests/npm.toml, tools/npm/app.js): sharp, bcrypt, argon2,
# better-sqlite3 и другие из tools/npm/package.json. Версии и суммы — в
# tools/npm/bun.lock; пакеты ставит сам Bun под musl, скрипты установки не
# запускаются. Без кэша пакетов нужна сеть.
set -euo pipefail
cd "$(dirname "$0")/.."
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
BUN=${BUN:-$cache/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip npm: нет $BUN"; exit 0; }
source tools/env.sh
root=$cache/dl-musl/root
mkdir -p out
pkgs=$cache/npm-native
mkdir -p "$pkgs"
cp tools/npm/{package.json,bun.lock} "$pkgs/"
BUN_INSTALL_CACHE_DIR=$cache/npm-cache "$root/lib/ld-musl-x86_64.so.1" --library-path "$root/usr/lib:$root/lib" \
    "$BUN" install --cwd="$pkgs" --frozen-lockfile --ignore-scripts --os=linux --cpu=x64 --libc=musl >out/test-npm-install.log 2>&1 ||
    { echo "FAIL npm: установка: $(tail -3 out/test-npm-install.log)"; exit 1; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
cp tools/npm/app.js "$rootfs/app/"
cp -a "$pkgs/node_modules" "$rootfs/app/"
data=out/test-npm-data.img
rm -f "$data"
truncate -s 256M "$data"
source tools/qemu-server.sh
export ROOTFS=$rootfs MANIFEST=manifests/npm.toml MEMORY=3G CPU=max TIMEOUT=900 APP_PORT=3000 DATA_DISK=$data
app=http://127.0.0.1:$((HOST_PORT + 2))
start_server npm
for ((i = 0; i < 240; i++)); do
    grep -aq "native modules listening" "$log" && break
    sleep 1
done
log_has "native modules listening" || fail "программа не запустилась"
list=$(curl --silent --fail --retry 20 --retry-delay 1 --retry-all-errors --max-time 10 "$app/list") || fail "программа не отвечает: $(grep -a 'app\[' "$log" | tail -4)"
bad=0
for name in $list; do
    # После отказа ядра программа перезапускается: остальные всё равно проверяются.
    curl --silent --fail --retry 60 --retry-delay 1 --retry-all-errors --max-time 10 "$app/list" >/dev/null || true
    out=$(curl --silent --get --data-urlencode "name=$name" --max-time 240 "$app/run") || out="нет ответа"
    if [[ $out == ok* ]]; then
        echo "ok   $name: ${out#ok }"
    else
        echo "bad  $name: $out"
        bad=$((bad + 1))
    fi
done
denied=$(grep -a "denied\|not in the profile\|unknown syscall" "$log" | grep -v metrics: | head -5 || true)
[[ -z $denied ]] || fail "отказы ядра: $denied"
((bad == 0)) || fail "не работают модулей: $bad"
echo "ok   нативные модули npm: $(wc -w <<<"$list"), профиль bun без добавок"
