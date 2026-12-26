#!/usr/bin/env bash
# Опознание базы: tools/base-id.sh ROOTFS пишет ROOTFS/etc/wsos-base — по
# строке «имя версия rN» на каждую среду, которая есть в дереве, и номер
# соглашения profiles (manifest/src/base.rs). Зовут его сценарии *-rootfs.sh
# последним шагом; файл каждый раз пишется заново.
#
# Затем tools/components.py пишет рядом с деревом ROOTFS.components — точный
# состав базы для `wsos audit`.
#
# Ревизия растёт, когда при той же версии среды меняется состав её базы:
# библиотеки, настройки, файлы рядом с ней.
set -euo pipefail
rootfs=${1:?ROOTFS}
repo=$(cd "$(dirname "$0")/.." && pwd)

declare -A revision=([bun]=1 [node]=1 [php]=4 [frankenphp]=4 [python]=2 [ruby]=2 [mariadb]=2)

# Программа запускается загрузчиком и библиотеками самой базы: glibc этой
# системы программ под musl не запустит.
output() {
    local file=$1 lib loader
    shift
    for loader in lib/ld-musl-x86_64.so.1 lib64/ld-linux-x86-64.so.2; do
        # Загрузчик берётся тот, который назван в самом файле.
        [[ -e $rootfs/$loader ]] && grep -q "interpreter: .*/${loader##*/}\]" <<<"$(readelf -lW "$rootfs/$file")" || continue
        lib=$rootfs/lib:$rootfs/usr/lib
        [[ $loader != lib64/* ]] || lib=$rootfs/lib/x86_64-linux-gnu:$rootfs/usr/lib/x86_64-linux-gnu
        # Абсолютная ссылка образа на хосте ведёт к загрузчику самого хоста: с
        # чужой glibc он падает.
        loader=$rootfs/$loader
        [[ $(readlink "$loader") != /* ]] || loader=$rootfs$(readlink "$loader")
        "$loader" --library-path "$lib" "$rootfs/$file" "$@"
        return
    done
    "$rootfs/$file" "$@"
}
add() { # add ИМЯ ФАЙЛ [КЛЮЧИ]: версия — первое число вида X.Y в ответе
    local name=$1 file=$2 version
    shift 2
    [[ -x $rootfs/$file ]] || return 0
    version=$(output "$file" "${@:---version}" 2>/dev/null </dev/null | grep -oEm1 '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1) || true
    [[ -n $version ]] || { echo "base-id: $file не называет своей версии" >&2; exit 1; }
    echo "$name $version r${revision[$name]}"
}
profiles=$(sed -n 's/^pub const PROFILES: u32 = \([0-9]*\);$/\1/p' "$repo/manifest/src/contracts.rs")
[[ -n $profiles ]] || { echo "base-id: нет PROFILES в manifest/src/contracts.rs" >&2; exit 1; }
{
    add bun bin/bun
    add node bin/node
    add php bin/php
    add frankenphp bin/frankenphp version
    add python usr/bin/python3
    add ruby usr/bin/ruby
    add mariadb bin/mariadbd
    echo "profiles $profiles"
} >"$rootfs/etc/wsos-base.new"
mv -f "$rootfs/etc/wsos-base.new" "$rootfs/etc/wsos-base"
python3 -I "$repo/tools/components.py" "$rootfs"
