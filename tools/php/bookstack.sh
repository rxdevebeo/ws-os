#!/usr/bin/env bash
# BookStack (Laravel) для WS-OS: закреплённый выпуск, зависимости
# из composer.lock, данные — ссылками в /data/bookstack. Composer работает до
# сборки образа и без скриптов пакетов.
#
#   tools/php/bookstack.sh КАТАЛОГ
set -euo pipefail
cd "$(dirname "$0")/../.."
source tools/php/common.sh
out=${1:?каталог}
dl=$cache/dl-bookstack
VERSION=26.12.1 SHA=2602da9a92525d83ba5514049c1cfcc45a9a29878cc80f705c60a1a59b60baa1
COMPOSER=2.11.4 COMPOSER_SHA=564e8ef1c09f08d3e3244b652e61379ee5153a8ea014debce0490ac9f81ec8de
get "bookstack-$VERSION.tar.gz" "https://github.com/BookStackApp/BookStack/archive/refs/tags/v$VERSION.tar.gz" "$SHA"
get "composer-$COMPOSER.phar" "https://getcomposer.org/download/$COMPOSER/composer.phar" "$COMPOSER_SHA"
rm -rf "$out"
mkdir -p "$out/.wsos"
tar -xzf "$dl/bookstack-$VERSION.tar.gz" -C "$out" --strip-components=1
COMPOSER_HOME=$dl/home COMPOSER_CACHE_DIR=$dl/packages php_host "$dl/composer-$COMPOSER.phar" install -d "$out" \
    --no-dev --no-scripts --no-plugins --no-interaction --no-progress --prefer-dist --optimize-autoloader >"$dl/composer.log" 2>&1 ||
    { tail -20 "$dl/composer.log" >&2; exit 1; }
# Список пакетов Laravel: каталог bootstrap/cache в образе не пишется.
APP_KEY=base64:$(head -c 32 /dev/zero | base64) php_host "$out/artisan" package:discover >"$dl/discover.log" 2>&1 ||
    { tail -20 "$dl/discover.log" >&2; exit 1; }
rm -rf "$out"/{tests,dev,.github,.forgejo,node_modules} "$out"/storage "$out"/public/{uploads,web.config}
ln -s /data/bookstack/storage "$out/storage"
ln -s /data/bookstack/public "$out/public/uploads"
cp userland/php/bookstack/router.php "$out/"
cp userland/php/{front,send,install}.php userland/php/bookstack/{env,setup,artisan}.php "$out/.wsos/"
echo "$out"
