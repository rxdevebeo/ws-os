#!/usr/bin/env bash
# wsos init в QEMU: пустой каталог → мастер → wsos check → wsos dev → ответ
# приложения, без ручной правки между ними.
#   tools/test-init.sh [ВАРИАНТ ...]
# ВАРИАНТ — СЦЕНАРИЙ:БАЗА[:tls][:out], без аргументов — все:
#   tls — с доменом: HTTPS с сертификатом разработки, http переадресует, клиент
#         ACME в Let's Encrypt не обращается;
#   out — с внешним сервисом: поднимается шлюз, неразрешённый путь отвергнут.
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
    php:mariadb php:sqlite python:none python:sqlite:tls go:none go:sqlite)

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
    flags=(--yes --scenario "$scenario" --database "$database")
    [[ :$more: != *:tls:* ]] || flags+=(--domain "example.com,www.example.com")
    [[ :$more: != *:out:* ]] || flags+=(--outbound api.example.com)
    cd "$work"
    "$repo/tools/wsos" init "${flags[@]}" >"$log" 2>&1 || fail "init"
    "$repo/tools/wsos" check wsos.toml >>"$log" 2>&1 || fail "check"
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
    get() { curl -skf --max-time "${2:-10}" "$url$1"; }
    start=$SECONDS got=
    while ((SECONDS - start < ${BOOT_LIMIT:-900})); do
        kill -0 "$dev" 2>/dev/null || fail "wsos dev завершился"
        got=$(get / 5 2>/dev/null || true)
        [[ $got != *"It works"* ]] || break
        sleep 1
    done
    [[ $got == *"It works"* ]] || fail "нет ответа за $((SECONDS - start)) с"
    took=$((SECONDS - start))
    if [[ $scenario != static ]]; then
        [[ $(get /healthz) == ok ]] || fail "/healthz: $(get /healthz)"
    fi
    if [[ $database != none ]]; then
        one=$(get / | grep -oE '[0-9]+')
        two=$(get / | grep -oE '[0-9]+')
        ((two == one + 1)) || fail "счётчик: $one, затем $two"
    fi
    if [[ :$more: == *:tls:* ]]; then
        code=$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' --max-time 10 "http://127.0.0.1:$((80 + off))/")
        [[ $code == "301 https://"* ]] || fail "http без переадресации: $code"
        ! grep -a "wsos-acme.*\(order\|issu\|authoriz\|letsencrypt\)" "$log" | grep -av '"/bin\|acme-v02.*:443\]' | grep -aq . ||
            fail "клиент ACME пошёл за сертификатом"
    fi
    if [[ :$more: == *:out:* ]]; then
        for ((i = 0; i < 60; i++)); do grep -aq "wsos-out: app: port 7001" "$log" && break; sleep 1; done
        log_has "wsos-out: app: port 7001" || fail "шлюз не запустился"
    fi
    for ((i = 0; i < 60; i++)); do grep -aq "machine is up" "$log" && break; sleep 1; done
    log_has "wsos dev: open $url/" || fail "wsos dev не назвал адрес $url/"
    report=$("$repo/tools/wsos" dev report 2>&1) || fail "dev report: $report"
    ! tr -d '\r' <"$log" | grep -a "outside profile\|EXCEPTION\|panic" || fail "отказ в логе"
    stop
    cd "$repo"
    rm -rf "$work" "$ROOTFS" "$ROOTFS.base" "$ROOTFS.app"
    unset ROOTFS
    echo "ok   init $case: ответ через $took с"
done
echo "ok   init"
