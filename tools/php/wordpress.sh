#!/usr/bin/env bash
# WordPress с официальным плагином SQLite Database Integration для
# tools/test-php.sh: скачивает закреплённые версии, сверяет SHA-256 и
# раскладывает в КАТАЛОГ готовый к образу сайт (база и загрузки — в /data).
#
#   tools/php/wordpress.sh КАТАЛОГ
set -euo pipefail
cd "$(dirname "$0")/../.."
out=${1:?каталог}
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos/dl-wordpress
WP=7.2 WP_SHA=acacf7a3a824549863e0815ad0f6b2733af8e57483957d44144bf1ba0fa8fc40
SQLITE=3.2.1 SQLITE_SHA=931fb6767b8296e69eb6e681725f4b194cc7faabb9b0976150553d14277bf798
mkdir -p "$cache"
get() { # get ФАЙЛ АДРЕС SHA256
    [[ -f $cache/$1 ]] && echo "$3  $cache/$1" | sha256sum -c --status && return 0
    curl --proto '=https' --tlsv1.2 -sSfL -o "$cache/$1" "$2"
    echo "$3  $cache/$1" | sha256sum -c --quiet
}
get "wordpress-$WP.tar.gz" "https://downloads.wordpress.org/release/wordpress-$WP.tar.gz" "$WP_SHA"
get "sqlite-$SQLITE.zip" "https://downloads.wordpress.org/plugin/sqlite-database-integration.$SQLITE.zip" "$SQLITE_SHA"
rm -rf "$out"
mkdir -p "$out"
tar -xzf "$cache/wordpress-$WP.tar.gz" -C "$out" --strip-components=1
plugin=wp-content/plugins/sqlite-database-integration
python3 -I -m zipfile -e "$cache/sqlite-$SQLITE.zip" "$out/wp-content/plugins/"
sed -e "s#{SQLITE_IMPLEMENTATION_FOLDER_PATH}#/app/wordpress/$plugin#g" \
    -e "s#{SQLITE_PLUGIN}#sqlite-database-integration/load.php#g" "$out/$plugin/db.copy" >"$out/wp-content/db.php"
cp userland/php/wordpress/{wp-config,router}.php "$out/"
mkdir "$out/.wsos"
cp userland/php/send.php "$out/.wsos/"
rm -rf "$out/wp-content/uploads"
ln -s /data/uploads "$out/wp-content/uploads"
echo "$out"
