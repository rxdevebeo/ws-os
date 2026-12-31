#!/usr/bin/env bash
# Файл фиксации всего, что входит в образ (этап 7): image.lock в корне.
#   tools/lock.sh          записать image.lock
#   tools/lock.sh check    сверить с текущим состоянием (код 1 — расхождение)
# Состав: тулчейн Rust, Cargo.lock, userland/tls-rs/Cargo.lock (сумма и число пакетов; в нём самом —
# версии и суммы крейтов), изменённые копии в vendor/ (версия и сумма
# дерева), загрузчик, Bun (версия и SHA-256 архива), пакеты Alpine (ветка,
# версия, SHA-256), скрипты приложений userland/js (SHA-256), пакеты npm и
# pip (нет). Сборка Bun под glibc (LIBC=glibc) берёт библиотеки системы и в
# образ сервера не идёт.
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C
tree_sum() {
    # Локальные результаты фаззинга и Cargo.lock автономных тестов smoltcp
    # не входят в сборку и отсутствуют в чистой копии репозитория.
    local extra=()
    if [[ $1 == vendor/smoltcp ]]; then extra=(! -path './Cargo.lock'); fi
    (cd "$1" && find . -type f ! -path './target/*' ! -path './fuzz/target/*' \
        ! -path './fuzz/corpus/*' ! -path './fuzz/artifacts/*' ! -path './fuzz/Cargo.lock' \
        "${extra[@]}" -print0 | sort -z | xargs -0 sha256sum) | sha256sum | cut -d' ' -f1
}
crate_version() { awk -F'"' '/^version *=/ { print $2; exit }' "$1/Cargo.toml"; }
lock_version() { awk -v n="$1" '$0 == "name = \"" n "\"" { getline; gsub(/version = |"/, ""); print; exit }' Cargo.lock; }
generate() {
    echo "# Фиксация состава образа WS-OS (tools/lock.sh). Изменение — отдельный коммит:"
    echo "# новые версии и суммы, трасса вызовов, тесты; проверка — tools/audit.sh."
    echo "toolchain $(awk -F'"' '/^channel/ { print $2 }' rust-toolchain.toml)"
    echo "cargo-lock $(sha256sum Cargo.lock | cut -d' ' -f1) packages $(grep -c '^\[\[package\]\]' Cargo.lock)"
    # Терминатор TLS (/bin/wsos-tls, /bin/wsos-acme) — свой Cargo.lock вне рабочего пространства.
    echo "cargo-lock-tls-rs $(sha256sum userland/tls-rs/Cargo.lock | cut -d' ' -f1) packages $(grep -c '^\[\[package\]\]' userland/tls-rs/Cargo.lock)"
    for d in vendor/*/; do
        d=${d%/}
        echo "vendor ${d#vendor/} $(crate_version "$d") $(tree_sum "$d")"
    done
    echo "bootloader $(lock_version bootloader)"
    bash tools/fetch-musl.sh --print-pins
    bash tools/fetch-bun-glibc.sh --print-pins
    bash tools/fetch-node.sh --print-pins
    bash tools/fetch-php.sh --print-pins
    grep -v '^#' tools/windows-pins.txt
    for f in userland/js/*.js; do
        echo "app /app/$(basename "$f") $(sha256sum "$f" | cut -d' ' -f1)"
    done
    # Программы, которые в образ кладут свои сценарии (FrankenPHP, Vaultwarden,
    # MariaDB, WordPress, Java и C# и другие): суммы архивов закреплены в самих сценариях,
    # здесь — сумма их перечня: новая версия видна и тут.
    for f in tools/fetch-*.sh tools/*-rootfs.sh tools/php/*.sh tools/ruby/app.sh tools/ruby/Gemfile.lock \
        tools/java/app.sh tools/dotnet/app.sh tools/wasm/app.sh; do
        pins=$(grep -oE '\b[0-9a-f]{64}\b' "$f" | sort -u || true)
        [[ -n $pins ]] || continue
        echo "pins $f $(sha256sum <<<"$pins" | cut -d' ' -f1) archives $(wc -l <<<"$pins")"
    done
    echo "npm none"
    echo "pip none"
}
case ${1:-} in
    "") generate >image.lock; echo "image.lock: $(grep -vc '^#' image.lock) записей" ;;
    check)
        if diff -u image.lock <(generate); then echo "image.lock совпадает"; else echo "image.lock устарел: tools/lock.sh" >&2; exit 1; fi ;;
    *) sed -n '1d;/^#/!q;p' "$0"; exit 2 ;;
esac
