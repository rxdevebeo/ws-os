#!/usr/bin/env bash
# Rootfs со средой, которую запускает манифест: Node.js, если в нём есть
# /bin/node (tools/node-rootfs.sh), PHP, если есть /bin/php
# (tools/php-rootfs.sh), MariaDB, если есть /bin/mariadbd
# (tools/mariadb-rootfs.sh, вместе с PHP или Bun), Ruby, если есть
# /usr/bin/ruby (tools/ruby-rootfs.sh, отдельно от остальных), иначе Bun (tools/bun-rootfs.sh); Bun остаётся рядом,
# если манифест запускает и его. Переменные — как у этих скриптов.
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
    exec tools/mariadb-rootfs.sh
fi
if runs node && runs php; then
    echo "$manifest: Node.js и PHP в одном образе не собираются (библиотеки Alpine разных наборов)" >&2
    exit 1
fi
if runs node; then WITH_BUN=$with exec tools/node-rootfs.sh; fi
if runs php; then WITH_BUN=$with exec tools/php-rootfs.sh; fi
exec tools/bun-rootfs.sh
