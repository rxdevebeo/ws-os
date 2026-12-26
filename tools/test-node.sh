#!/usr/bin/env bash
# Node.js на WS-OS в QEMU, профиль node (manifests/node.toml):
# программа check (userland/node/check.mjs — стандартная библиотека), express с
# node:sqlite на томе под печатью, fastify с WebSocket в двух экземплярах,
# падение и перезапуск, мягкая остановка, сброс машины. Вызовов вне профиля
# быть не должно. Затем те же нативные модули npm, что у Bun (tools/npm).
# Нужен tools/fetch-node.sh; без него тест пропускается.
#   ONLY=app|npm — одна часть
set -euo pipefail
cd "$(dirname "$0")/.."
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
rootfs=$(tools/node-rootfs.sh) || { [[ $? == 3 ]] && { echo "skip node: нет Node.js (tools/fetch-node.sh)"; exit 0; }; exit 1; }
source tools/qemu-server.sh
mkdir -p out
musl=$cache/dl-musl/root
bun=$cache/bun-musl/bun-linux-x64-musl/bun
install() { # install КАТАЛОГ — пакеты по его bun.lock, без скриптов установки
    local pkgs=$cache/node-$(basename "$1")
    mkdir -p "$pkgs"
    cp "$1"/{package.json,bun.lock} "$pkgs/"
    BUN_INSTALL_CACHE_DIR=$cache/npm-cache "$musl/lib/ld-musl-x86_64.so.1" --library-path "$musl/usr/lib:$musl/lib" \
        "$bun" install --cwd="$pkgs" --frozen-lockfile --ignore-scripts --os=linux --cpu=x64 --libc=musl >out/test-node-install.log 2>&1 ||
        { echo "FAIL node: установка: $(tail -3 out/test-node-install.log)"; exit 1; }
    rm -rf "$rootfs/app/node_modules"
    cp -a "$pkgs/node_modules" "$rootfs/app/"
}
clean_log() {
    tr -d '\r' <"$log" | grep -a "outside profile\|not in the profile\|unknown syscall\|EXCEPTION\|panic" | grep -v metrics: | head -5 >out/test-node-denied || true
    [[ ! -s out/test-node-denied ]] || fail "отказы ядра: $(cat out/test-node-denied)"
}
said() { tr -d '\r' <"$log" | grep -a "$1" | tail -"${2:-4}"; }
wait_log() {
    for ((i = 0; i < $2; i++)); do
        grep -aq "$1" "$log" && return 0
        sleep 1
    done
    return 1
}
data=out/test-node-data.img
export ROOTFS=$rootfs MEMORY=3G CPU=max TIMEOUT=900 APP_PORT=3000 DATA_DISK=$data WSOS_RESTART=1
app=http://127.0.0.1:$((HOST_PORT + 2))
live=http://127.0.0.1:$((HOST_PORT + 3))
get() { curl --silent --show-error --fail --max-time 60 --retry 60 --retry-delay 1 --retry-all-errors "$@"; }

if [[ ${ONLY:-app} == app ]]; then
    rm -f "$data"
    truncate -s 256M "$data"
    install tools/node
    tools/node/cert.sh "$rootfs/app/tls"
    head -c 20000000 /dev/urandom >"$rootfs/app/big.bin"
    export MANIFEST=manifests/node.toml TLS_PORT=3001
    start_server node
    wait_log "check\[[0-9]*\]: exited with code" 600 || fail "check не завершился: $(said 'check\[')"
    tr -d '\r' <"$log" | grep -a "check\[[0-9]*\]: FAIL" && fail "check.mjs"
    log_has "check\[[0-9]*\]: exited with code 0" || fail "check.mjs: $(said 'check\[')"
    checks=$(tr -d '\r' <"$log" | grep -ac "check\[[0-9]*\]: ok ")
    ((checks >= 19)) || fail "check.mjs: $checks проверок"
    echo "ok   check.mjs: $checks проверок; $(said 'ok version:' 1 | sed 's/.*ok version: //'); $(said 'ok no-processes:' 1 | sed 's/.*ok //')"

    [[ $(get "$app/") == *'"framework":"express"'* ]] || fail "express: $(get "$app/")"
    for i in $(seq 20); do get -H 'Content-Type: application/json' -d "{\"v\":\"r$i\"}" "$app/rows" >/dev/null || fail "POST /rows $i"; done
    [[ $(get "$app/rows") == '{"n":20,"last":20}' ]] || fail "строки: $(get "$app/rows")"
    want=$(sha256sum <"$rootfs/app/big.bin" | cut -d' ' -f1)
    [[ $(get --data-binary @"$rootfs/app/big.bin" -H 'Content-Type: application/octet-stream' "$app/hash") == "$want" ]] || fail "тело 20 МБ"
    [[ $(get "$app/file" | sha256sum | cut -d' ' -f1) == "$want" ]] || fail "sendFile 20 МБ"
    [[ $(get -r 5-9 "$app/file" | xxd -p) == $(dd if="$rootfs/app/big.bin" bs=1 skip=5 count=5 status=none | xxd -p) ]] || fail "Range"
    [[ $(curl -s -o /dev/null -w '%{http_code}' "$app/bad") == 500 ]] || fail "ошибка обработчика не 500"
    x=$(get "$app/work?n=100000")
    # Строка — одной записью: иначе ответы двадцати curl перемешаются.
    # Без KVM двадцать сразу не укладываются в срок ответа шлюза (60 с).
    [[ ${WSOS_QEMU_ACCEL:-} == tcg ]] && workers=6 || workers=20
    seq 60 | xargs -P "$workers" -I{} sh -c 'r=$(curl -sf --max-time 120 "$0") && printf "%s\n" "$r"' "$app/work?n=100000" >out/test-node-work || fail "worker_threads под печатью: $(said 'web' 6)"
    [[ $(sort -u out/test-node-work) == "$x" && $(wc -l <out/test-node-work) == 60 ]] || fail "worker_threads: ответы разные"
    seq 2000 | xargs -P 40 -n 50 sh -c 'for i; do echo "url = '"$app"'/"; echo "output = /dev/null"; done | curl -sS --fail --config -' _ || fail "2000 запросов"
    echo "ok   express: JSON, node:sqlite на томе, тело и файл 20 МБ, Range, 60 worker_threads, 2000 запросов в 40 соединений"

    [[ $(get "$live/") == *'"framework":"fastify"'* ]] || fail "fastify"
    [[ $(get -H 'Content-Type: application/json' -d '{"name":"wsos"}' "$live/echo") == '{"hello":"wsos"}' ]] || fail "fastify POST"
    [[ $(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d '{}' "$live/echo") == 400 ]] || fail "схема fastify"
    python3 -I - "$((HOST_PORT + 3))" <<'P' || fail "WebSocket"
import base64, os, socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), 20)
s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: "
          + base64.b64encode(os.urandom(16)) + b"\r\n\r\n")
buf = b""
while b"\r\n\r\n" not in buf:
    buf += s.recv(4096)
assert b" 101 " in buf.split(b"\r\n")[0], buf
mask = os.urandom(4)
s.sendall(b"\x81\x85" + mask + bytes(c ^ mask[i % 4] for i, c in enumerate(b"hello")))
buf = buf.split(b"\r\n\r\n", 1)[1]
while len(buf) < 12:
    buf += s.recv(4096)
assert buf[2:12] == b"echo hello", buf
P
    echo "ok   fastify: схема, WebSocket, 2 экземпляра"

    curl -s --max-time 10 "$app/crash" >/dev/null || true
    wait_log "Error: crash asked" 20 || fail "нет текста исключения в логе"
    [[ $(get "$app/rows") == '{"n":20,"last":20}' ]] || fail "после падения: $(get "$app/rows")"
    clean_log
    echo "ok   исключение: текст в логе, программа перезапущена, строки на месте"
    kill -9 "$qemu"
    wait "$qemu" 2>/dev/null || true
    start_server node out/test-node.img
    for ((i = 0; i < 300; i++)); do [[ $(curl -s --max-time 5 "$app/rows") == '{"n":20,"last":20}' ]] && break; sleep 1; done
    [[ $(get "$app/rows") == '{"n":20,"last":20}' ]] || fail "после сброса машины: $(get "$app/rows")"
    clean_log
    echo "ok   сброс машины: 20 строк на месте, вызовов вне профиля нет; $(get "$url/metrics" | grep -E '^user_syscall_quiet' || true)"
    qmp quit || true
    wait "$qemu" 2>/dev/null || true
fi

if [[ ${ONLY:-npm} == npm ]]; then
    rm -f "$data"
    truncate -s 256M "$data"
    install tools/npm
    cp tools/npm/app.js "$rootfs/app/app.cjs"
    sed 's#"/bin/bun", "/app/app.js"#"/bin/node", "/app/app.cjs"#; s#profile = "bun"#profile = "node"#' manifests/npm.toml >out/test-node-npm.toml
    export MANIFEST=out/test-node-npm.toml TLS_PORT=
    start_server node-npm
    wait_log "native modules listening" 300 || fail "программа не слушает: $(said 'app\[')"
    list=$(get "$app/list") || fail "программа не отвечает: $(said 'app\[')"
    bad=0
    for name in $list; do
        out=$(get --get --data-urlencode "name=$name" "$app/run") || out="нет ответа"
        [[ $out == ok* ]] || { echo "bad  $name: $out"; bad=$((bad + 1)); }
    done
    clean_log
    ((bad == 0)) || fail "не работают модулей: $bad"
    echo "ok   нативные модули npm под Node.js: $(wc -w <<<"$list")"
fi
