#!/usr/bin/env bash
# Уязвимости в базах программ: собирает каждую и сверяет её состав с OSV
# (tools/components.py, wsos audit). Ошибка — уязвимость, для которой уже есть
# исправление, или несостоявшаяся проверка. Раз в сутки —
# .github/workflows/audit.yml.
#   tools/audit-bases.sh [БАЗА…]   по умолчанию все: bun node php frankenphp
#                                  mariadb python ruby
# Наружу уходят имена и версии пакетов. Код: 0 — чисто, 1 — есть что
# исправить, 2 — проверено не всё.
set -uo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
[[ $# -gt 0 ]] || set -- bun node php frankenphp mariadb python ruby
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
work=$WSOS_TARGET_DIR/audit-bases
mkdir -p "$work"
worst=0
need() { [[ -e $cache/$1 ]] || "tools/$2" >&2; }
build() {
    export ROOTFS=$work/$1
    need bun-musl/bun-linux-x64-musl/bun fetch-musl.sh || return
    case $1 in
    bun) tools/bun-rootfs.sh ;;
    node) need dl-node/root/usr/bin/node fetch-node.sh && tools/node-rootfs.sh ;;
    php) need dl-php/root/usr/bin/php84 fetch-php.sh && tools/php-rootfs.sh ;;
    frankenphp)
        need dl-php/root/usr/bin/php84 fetch-php.sh && need dl-frankenphp/frankenphp-gnu fetch-frankenphp.sh &&
            tools/frankenphp-rootfs.sh ;;
    mariadb) tools/mariadb-rootfs.sh ;;
    python) PY_PKGS='' tools/py-rootfs.sh ;;
    ruby) tools/ruby-rootfs.sh ;;
    *) echo "нет базы $1" >&2; return 2 ;;
    esac
}
for name; do
    if ! (build "$name") >"$work/$name.log" 2>&1; then
        echo "$name: база не собрана, не проверена:"
        tail -5 "$work/$name.log"
        worst=2
        continue
    fi
    code=0
    tools/wsos bundle "$work/$name.img" --base "$work/$name" >/dev/null &&
        tools/wsos audit --release "$work/$name.img" --fixable || code=$?
    ((code <= worst)) || worst=$code
    rm -rf "${work:?}/$name" "$work/$name.img" "$work/$name.img.base"
done
exit "$worst"
