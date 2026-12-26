#!/usr/bin/env bash
# wsos init в QEMU: пустой каталог → мастер → wsos check → wsos dev → ответ
# приложения, без ручной правки между ними.
#   tools/test-init.sh [ВАРИАНТ ...]
# ВАРИАНТ — СЦЕНАРИЙ:БАЗА[:tls][:out], без аргументов — все:
#   tls — с доменом: HTTPS с сертификатом разработки, http переадресует, клиент
#         ACME в Let's Encrypt не обращается;
#   out — с внешним сервисом: поднимается шлюз, неразрешённый путь отвергнут.
# Или КАРКАС:БАЗА — готовый проект (laravel, wordpress, rails; версии
# закреплены в tools/frankenphp/laravel.sh, tools/php/wordpress.sh,
# tools/ruby/app.sh), который мастер узнаёт сам: / отвечает 200 или уводит на
# установку, задания и очередь работают.
# Для каждого: ответ и /healthz, с базой — счётчик растёт, wsos dev report без
# отказов профиля и outbound.
#
# Варианты идут по одному. Параллельно — отдельными запусками с разным
# PORT_OFFSET и готовым ядром (WSOS_KERNEL, WSOS_IMAGE_TOOL).
# Go: нужна команда go (или GO=путь), PHP и Node.js скачает tools/wsos.
set -euo pipefail
cd "$(dirname "$0")/.."
repo=$PWD
source tools/env.sh
source tools/log.sh
off=${PORT_OFFSET:-22000}
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
mkdir -p out
cases=("$@")
((${#cases[@]})) || cases=(static:none static:none:tls bun:none bun:sqlite:tls:out bun:mariadb node:none:tls node:sqlite
    php:mariadb php:sqlite python:none python:sqlite:tls go:none go:sqlite ruby:none
    laravel:sqlite wordpress:mariadb:tls rails:sqlite)

# project КАРКАС — его файлы в текущий каталог, как у разработчика; код 1 — не каркас.
project() {
    local from
    case $1 in
    laravel)
        "$repo/tools/frankenphp/laravel.sh" "$PWD" >/dev/null
        cd "$PWD" # скрипт создал каталог заново
        mkdir -p app/Jobs # по нему мастер ставит обработчик очереди
        ;;
    wordpress)
        "$repo/tools/php/wordpress.sh" "$PWD" >/dev/null
        cd "$PWD" # скрипт создал каталог заново
        # Обычная установка: без SQLite и файлов проверочного сайта.
        rm -rf .wsos router.php wp-config.php wp-content/db.php wp-content/plugins/sqlite-database-integration
        ;;
    rails)
        from=$("$repo/tools/ruby/app.sh")
        tar -C "$from/app" -cf - --exclude=./storage . | tar -xf -
        ;;
    *) return 1 ;;
    esac
}

dev=
stop() {
    [[ -z $dev ]] || { kill "$dev" 2>/dev/null || true; wait "$dev" 2>/dev/null || true; }
    pkill -f "hostfwd=tcp:127.0.0.1:$((22 + off))-" 2>/dev/null || true
    dev=
}
trap stop EXIT
fail() {
    echo "FAIL init $case: $*, лог: $log"
    tr -d '\r' <"$log" | grep -av metrics: | tail -15
    exit 1
}

for case in "${cases[@]}"; do
    IFS=: read -r scenario database more <<<"$case"
    name=${case//:/-}
    log=$repo/out/test-init-$name.log
    work=$cache/test-init/$name
    rm -rf "$work"
    mkdir -p "$work"
    : >"$log"
    go=${GO:-go}
    if [[ $scenario == go ]] && ! command -v "$go" >/dev/null; then
        echo "skip init $case: нет команды go"
        continue
    fi
    flags=(--yes --database "$database")
    [[ :$more: != *:tls:* ]] || flags+=(--domain "example.com,www.example.com")
    [[ :$more: != *:out:* ]] || flags+=(--outbound api.example.com)
    cd "$work"
    framework=
    case $scenario in
    laravel|wordpress|rails) framework=1; project "$scenario" >>"$log" 2>&1 || fail "проект" ;;
    *) flags+=(--scenario "$scenario") ;;
    esac
    "$repo/tools/wsos" init "${flags[@]}" >"$log" 2>&1 || fail "init"
    "$repo/tools/wsos" check wsos.toml >>"$log" 2>&1 || fail "check"
    [[ -z $framework ]] || grep -qi "^found   $scenario" "$log" || fail "каркас не узнан"
    [[ $scenario != go ]] || CGO_ENABLED=0 GOOS=linux GOARCH=amd64 "$go" build -o server . >>"$log" 2>&1 || fail "go build"
    # Свой каталог базы: параллельный запуск пересобрал бы общий.
    export ROOTFS=$WSOS_TARGET_DIR/rootfs-init-$name
    "$repo/tools/wsos" dev --manifest wsos.toml --port-offset "$off" --no-watch >>"$log" 2>&1 &
    dev=$!
    if [[ :$more: == *:tls:* ]]; then
        url=https://127.0.0.1:$((443 + off))
    elif [[ $scenario == static ]]; then
        url=http://127.0.0.1:$((80 + off))
    else
        url=http://127.0.0.1:$((3000 + off))
    fi
    get() { curl -skf --max-time "${2:-10}" "${@:3}" "$url$1"; }
    start=$SECONDS got=
    while ((SECONDS - start < ${BOOT_LIMIT:-900})); do
        kill -0 "$dev" 2>/dev/null || fail "wsos dev завершился"
        got=$(get / 20 2>/dev/null || true)
        # Каркас отвечает своей страницей; -f оставляет код ошибки пустым ответом.
        [[ -z $framework ]] || ! get / 20 -o /dev/null 2>/dev/null || got="It works"
        [[ $got != *"It works"* ]] || break
        sleep 1
    done
    [[ $got == *"It works"* ]] || fail "нет ответа за $((SECONDS - start)) с"
    took=$((SECONDS - start))
    if [[ -n $framework ]]; then
        case $scenario in
        wordpress) [[ $(get /wp-admin/install.php 60) == *WordPress* ]] || fail "страница установки" ;;
        *) get /up 30 >/dev/null || fail "/up" ;;
        esac
        # Обработчик очереди жив и не перезапускается.
        [[ $scenario == wordpress ]] || ! grep -aq "queue.*exited with code" "$log" || fail "очередь завершилась"
    elif [[ $scenario != static ]]; then
        [[ $(get /healthz) == ok ]] || fail "/healthz: $(get /healthz)"
    fi
    if [[ $database != none && -z $framework ]]; then
        one=$(get / | grep -oE '[0-9]+')
        two=$(get / | grep -oE '[0-9]+')
        ((two == one + 1)) || fail "счётчик: $one, затем $two"
    fi
    if [[ :$more: == *:tls:* ]]; then
        code=$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' --max-time 10 "http://127.0.0.1:$((80 + off))/")
        [[ $code == "301 https://"* ]] || fail "http без переадресации: $code"
        ! grep -aq . <<<"$(grep -a "wsos-acme.*\(order\|issu\|authoriz\|letsencrypt\)" "$log" | grep -av '"/bin\|acme-v02.*:443\]')" ||
            fail "клиент ACME пошёл за сертификатом"
    fi
    if [[ :$more: == *:out:* ]]; then
        for ((i = 0; i < 60; i++)); do grep -aq "wsos-out: app: port 7001" "$log" && break; sleep 1; done
        log_has "wsos-out: app: port 7001" || fail "шлюз не запустился"
    fi
    for ((i = 0; i < 60; i++)); do grep -aq "machine is up" "$log" && break; sleep 1; done
    log_has "machine is up" || fail "машина не запустилась"
    # Сайт с именем спрашивают по имени: оно ведёт на рабочий сервер, а не сюда.
    log_has "wsos dev: \(open $url\|ask the site by its name: .*:127\.0\.0\.1 ${url%%:*}://[^:/]*:${url##*:}\)/" ||
        fail "wsos dev не назвал адрес $url/"
    report=$("$repo/tools/wsos" dev report 2>&1) || fail "dev report: $report"
    ! tr -d '\r' <"$log" | grep -a "outside profile\|EXCEPTION\|panic" || fail "отказ в логе"
    stop
    cd "$repo"
    rm -rf "$work" "$ROOTFS" "$ROOTFS.base" "$ROOTFS.app"
    unset ROOTFS
    echo "ok   init $case: ответ через $took с"
done
echo "ok   init"
