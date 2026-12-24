#!/usr/bin/env bash
# `wsos update` (cli/src/update.rs) в QEMU: тот же выпуск на новой базе.
#   - «сервер» — обычный образ, на него выкачен выпуск; в каталоге проекта
#     после этого другой код. `wsos dev` сервером не служит: он подтверждает
#     каждый выпуск сам, и отката пробы не увидеть;
#   - без новой сборки базы — «nothing to update»;
#   - база, на которой приложение не запускается: wsos dev test её не
#     пропускает, а с --untested прежний выпуск возвращает --check;
#   - deploy --live с новой базой — отказ до заливки;
#   - новая база: сервер отвечает её файлом и прежним кодом приложения,
#     `release components` называет новую версию;
#   - второй раз обновлять нечего: файл выпуска — уже новый.
# Порты хоста: сервер — HOST_PORT и следующие, машина wsos dev test — со
# сдвигом HOST_PORT + 1000.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/log.sh
source tools/env.sh
repo=$PWD
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip update: нет $BUN"; exit 0; }
export HOST_PORT=${HOST_PORT:-19480}
work=$repo/out/test-update
log=$work/server.log
rm -rf "${work:?}"
mkdir -p "$work/proj" "$work/ssh" "$work/secrets/release" "$work/secrets/audit"
url=http://127.0.0.1:$((HOST_PORT + 2))
server=
cleanup() {
    touch "$work/stop"
    [[ -z $server ]] || kill $(pgrep -P "$server") "$server" 2>/dev/null || true
    wait 2>/dev/null || true
}
trap cleanup EXIT
fail() {
    echo "FAIL update: $*, логи: $work"
    exit 1
}
code() {
    cat >"$work/proj/server.js" <<JS
import { existsSync, readFileSync } from "node:fs";
const lib = existsSync("/etc/fixed") ? readFileSync("/etc/fixed", "utf8").trim() : "old";
if (lib === "broken") process.exit(1);
Bun.serve({ port: 3000, fetch: () => new Response("$1 " + lib) });
JS
}
code v1
cat >"$work/proj/wsos.toml" <<'EOT'
volume = true

[program.app]
command = ["/bin/bun", "/app/server.js"]
profile = "bun"
port = 3000
EOT

ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$work/ssh/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$work/ssh/client"
cp "$work/ssh/client.pub" "$work/ssh/authorized_keys"
ssh-keygen -q -t ed25519 -N "" -C release -f "$work/release"
cp "$work/release.pub" "$work/secrets/release/ed25519.pub"
python3 -I -c 'import secrets; print(secrets.token_hex(32))' >"$work/secrets/audit/key"
truncate -s 160M "$work/data.img"
truncate -s 400M "$work/releases.img"
# Та же сборка базы, что у tools/wsos.
rootfs=$(BUN='' tools/runtime-rootfs.sh "$work/proj/wsos.toml")
{ read -r base; read -r _; } < <(tools/rootfs-layers.sh "$rootfs")
mkdir "$work/image"
cp -r "$work/proj" "$work/image/app"
ROOTFS=$work/image BASE=$base SECRETS=$work/secrets MANIFEST=$work/proj/wsos.toml WSOS_SSH_DIR=$work/ssh \
    OUT=$work/server.img tools/build.sh >"$work/build.log" 2>&1 || fail "сборка образа: $(tail -5 "$work/build.log")"
free_port "$HOST_PORT" $((HOST_PORT + 1)) $((HOST_PORT + 2)) || fail "порты заняты"
# reboot завершает QEMU: сервер запускается снова с теми же дисками.
(
    while [[ ! -e $work/stop ]]; do
        IMG=$work/server.img DATA_DISK=$work/data.img RELEASE_DISK=$work/releases.img APP_PORT=3000 \
            QMP_PORT=$((HOST_PORT + 4)) MEMORY=2G CPU=max SMP=2 tools/qemu.sh </dev/null >>"$log" 2>&1 || true
        sleep 1
    done
) &
server=$!
get() { curl -sf --max-time 20 "$url/"; }
answers() { # answers ОТВЕТ: после загрузки приложение поднимается не сразу
    local i
    for ((i = 0; i < 180; i++)); do
        [[ $(get 2>/dev/null) == "$1" ]] && return 0
        sleep 1
    done
    return 1
}
answers "v1 old" || fail "сервер не ответил: $(tail -5 "$log")"
cd "$work/proj"
export WSOS_SSH_KEY=$work/ssh/client WSOS_SSH_PORT=$((HOST_PORT + 1)) WSOS_SSH_INSECURE=1
export WSOS_RELEASE_KEY=$work/release
host=wsos@127.0.0.1
console() {
    ssh -F none -p "$WSOS_SSH_PORT" -i "$WSOS_SSH_KEY" -o IdentitiesOnly=yes -o BatchMode=yes -o LogLevel=ERROR \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "$host" "$@" </dev/null
}
out=$("$repo/tools/wsos" deploy "$host" --manifest wsos.toml --app . --base "$base" --untested --live --check "$url/" 2>&1) ||
    fail "deploy: $out"
[[ $(get) == "v1 old" ]] || fail "после deploy: $(get)"
code v2-unfinished
echo "ok   на сервере выпуск v1, в каталоге проекта — другой код"

out=$("$repo/tools/wsos" update "$host" --check "$url/" 2>&1) || fail "update без новой базы: $out"
grep -q "nothing to update" <<<"$out" || fail "update без новой базы: $out"
echo "ok   tools/wsos собрал ту же базу: обновлять нечего"

# Новые базы: лишний файл и другая версия одного пакета. Прежние файлы —
# жёсткие ссылки, их не менять.
package=$(sed -n 's/^base Alpine:[^ ]* \([^ ]*\) [0-9].*/\1/p' "$base.components" | sed -n 1p)
[[ -n $package ]] || fail "в составе базы нет пакетов: $(head -5 "$base.components")"
for name in fixed broken; do
    cp -al "$base" "$work/$name"
    [[ ! -e $work/$name/etc/fixed ]] || fail "в базе уже есть /etc/fixed"
    mkdir -p "$work/$name/etc"
    echo "$name" >"$work/$name/etc/fixed"
    sed "s/^\(base Alpine:[^ ]* $package\) .*/\1 9999.0-r0/" "$base.components" >"$work/$name.components"
done
update() { "$repo/tools/wsos" update "$host" --check "$url/" --port-offset "$((HOST_PORT + 1000))" "$@" 2>&1; }

if out=$(update --base "$work/broken"); then fail "негодная база прошла wsos dev test: $out"; fi
grep -q "does not work on the new base; $host is not touched" <<<"$out" || fail "причина не названа: $(tail -20 <<<"$out")"
[[ $(get) == "v1 old" ]] || fail "сервер изменился: $(get)"
echo "ok   негодная база: остановлена на wsos dev test, сервер не тронут"
if out=$(update --base "$work/broken" --untested); then fail "негодная база выкачена: $out"; fi
# Проба была: выпуск загрузился и не ответил, а не остался незапущенным.
grep -q "gave no 2xx within .*back to the previous release" <<<"$out" || fail "пробы не было: $out"
grep -q "check: the previous one is running" <<<"$out" || fail "возврат: $out"
answers "v1 old" || fail "прежний выпуск не вернулся: $(get), $out"
echo "ok   негодная база без проверки: прежний выпуск вернулся"

if out=$("$repo/tools/wsos" deploy "$host" --manifest wsos.toml --app . --base "$work/fixed" --untested --live --work "$work/live" 2>&1); then
    fail "база сменилась на ходу: $out"
fi
grep -q -- "--live: the base is" <<<"$out" && ! grep -q "uploading" <<<"$out" || fail "deploy --live с новой базой: $out"
echo "ok   deploy --live с новой базой: отказ до заливки"

out=$(update --base "$work/fixed") || fail "update: $(tail -30 <<<"$out")"
grep -q "~ $package .* -> 9999.0-r0" <<<"$out" || fail "разница версий не показана: $out"
answers "v1 fixed" || fail "после обновления: $(get)"
components=$(console release components)
grep -q "$package 9999.0-r0" <<<"$components" || fail "состав на сервере прежний"
echo "ok   новая база: приложение прежнее, сервер называет новую версию"

out=$(update --base "$work/fixed") || fail "второе обновление: $out"
grep -q "nothing to update" <<<"$out" || fail "второе обновление: $out"
echo "ok   update"
