#!/usr/bin/env bash
# Rootfs со средой, которую запускает манифест: Node.js, если в нём есть
# /bin/node (tools/node-rootfs.sh), PHP, если есть /bin/php
# (tools/php-rootfs.sh), MariaDB, если есть /bin/mariadbd
# (tools/mariadb-rootfs.sh, вместе с PHP или Bun), Ruby, если есть
# /usr/bin/ruby (tools/ruby-rootfs.sh, отдельно от остальных), Python, если есть
# /usr/bin/python3 или /usr/bin/python3.N (tools/py-rootfs.sh, тоже отдельно;
# пакеты приложение несёт само), иначе Bun (tools/bun-rootfs.sh). Bun остаётся
# рядом, только если манифест запускает и его: программе на Go и сайту из одних
# файлов чужой интерпретатор в образе не нужен. Переменные — как у этих скриптов.
#
# WSOS_FETCH=1 — недостающие и устаревшие среды сначала скачать
# (tools/fetch-*.sh, суммы закреплены в них). Без неё нет среды — код 3, а
# закреплены другие версии — код 1 (tools/cache-check.sh).
#
# Готовая система, которую запускает манифест (/app/wordpress, /app/drupal,
# /app/bookstack), собирается рецептом tools/php/ИМЯ.sh, если PHP_APP не задан.
# Со своими модулями: собрать рецептом, добавить их и передать каталог в PHP_APP.
#
#   tools/runtime-rootfs.sh [MANIFEST]
set -euo pipefail
# Путь — от каталога вызова: у wsos dev и deploy это проект, не репозиторий.
manifest=${1:+$(realpath -e "$1")}
cd "$(dirname "$0")/.."
runs() { [[ -n $manifest ]] && grep -q "\"/bin/$1\"" "$manifest"; }
with=0
! runs bun || with=1
fetch() { # fetch КАТАЛОГ ФАЙЛ СКРИПТ — скачать, если файла нет или закреплены другие версии
    local cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
    [[ ${WSOS_FETCH:-0} == 1 ]] || return 0
    [[ ! -e $cache/$2 ]] || ! tools/cache-check.sh "$3" "$cache/$1" 2>/dev/null || return 0
    echo "runtime: $3" >&2
    "$3" >&2
}
python=
[[ -z $manifest ]] || python=$(grep -oE '"/usr/bin/python3(\.[0-9]+)?"' "$manifest" | sort -u | tr -d '"' || true)
if [[ -n $python ]]; then
    [[ $python != *$'\n'* ]] || { echo "$manifest: разные версии Python в одном образе не собираются" >&2; exit 1; }
    for other in bun node php mariadbd; do
        ! runs "$other" || { echo "$manifest: Python и $other в одном образе не собираются" >&2; exit 1; }
    done
    PY=$(readlink -f "$python") PY_PKGS=${PY_PKGS-} exec tools/py-rootfs.sh
fi
fetch dl-musl bun-musl/bun-linux-x64-musl/bun tools/fetch-musl.sh
! runs node || fetch dl-node dl-node/root/usr/bin/node tools/fetch-node.sh
! runs php || fetch dl-php dl-php/root/usr/bin/php84 tools/fetch-php.sh
if [[ -z ${PHP_APP+x} ]] && runs php; then
    PHP_APP=
    for recipe in wordpress drupal bookstack; do
        grep -q "\"/app/$recipe/" "$manifest" || continue
        PHP_APP+=" $("tools/php/$recipe.sh" "${WSOS_TARGET_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/target}/php-site/$recipe")"
    done
    export PHP_APP
fi
if [[ -n $manifest ]] && grep -q '"/usr/bin/ruby"' "$manifest"; then
    for other in bun node php mariadbd; do
        ! runs "$other" || { echo "$manifest: Ruby и $other в одном образе не собираются" >&2; exit 1; }
    done
    exec tools/ruby-rootfs.sh
fi
if runs mariadbd; then
    ! runs node || { echo "$manifest: Node.js и MariaDB в одном образе не собираются" >&2; exit 1; }
    if runs php; then export WITH_PHP=1 WITH_BUN=$with; fi
    # Засев в базе, а не в /app: каталог приложения у разработчика свой.
    ! grep -q '=/share/mariadb/my.cnf"' "$manifest" || export MARIADB_SHARE=1
    exec tools/mariadb-rootfs.sh
fi
if runs node && runs php; then
    echo "$manifest: Node.js и PHP в одном образе не собираются (библиотеки Alpine разных наборов)" >&2
    exit 1
fi
if runs node; then WITH_BUN=$with exec tools/node-rootfs.sh; fi
if runs php; then WITH_BUN=$with exec tools/php-rootfs.sh; fi
[[ -n $manifest && $with == 0 ]] || exec tools/bun-rootfs.sh
rootfs=$(ROOTFS=${ROOTFS:-${WSOS_TARGET_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/target}/rootfs-plain} tools/bun-rootfs.sh)
rm -f "$rootfs/bin/bun" "$rootfs"/app/*.js
tools/base-id.sh "$rootfs"
echo "$rootfs"
