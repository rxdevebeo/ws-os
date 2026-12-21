#!/usr/bin/env bash
# Проверочный Laravel с Octane для FrankenPHP: каркас
# закреплённого выпуска, зависимости из userland/frankenphp/laravel/composer.lock,
# поверх — файлы проекта. Скрипты и плагины пакетов не запускаются. Нужны
# tools/fetch-php.sh (PHP для Composer).
#
#   tools/frankenphp/laravel.sh КАТАЛОГ
set -euo pipefail
cd "$(dirname "$0")/../.."
source tools/php/common.sh
out=${1:?каталог}
dl=$cache/dl-laravel
VERSION=13.11.0 SHA=afd5c6f2d147287b6ccc04b505cc673e12bb583ceb4d68c763c5c2646431639d
COMPOSER=2.11.4 COMPOSER_SHA=564e8ef1c09f08d3e3244b652e61379ee5153a8ea014debce0490ac9f81ec8de
get "laravel-$VERSION.tar.gz" "https://github.com/laravel/laravel/archive/refs/tags/v$VERSION.tar.gz" "$SHA"
get "composer-$COMPOSER.phar" "https://getcomposer.org/download/$COMPOSER/composer.phar" "$COMPOSER_SHA"
rm -rf "$out"
mkdir -p "$out"
tar -xzf "$dl/laravel-$VERSION.tar.gz" -C "$out" --strip-components=1
cp -r userland/frankenphp/laravel/. "$out/"
COMPOSER_HOME=$dl/home COMPOSER_CACHE_DIR=$dl/packages php_host "$dl/composer-$COMPOSER.phar" install -d "$out" \
    --no-dev --no-scripts --no-plugins --no-interaction --no-progress --prefer-dist --optimize-autoloader >"$dl/composer.log" 2>&1 ||
    { tail -20 "$dl/composer.log" >&2; exit 1; }
cp "$out/vendor/laravel/octane/src/Commands/stubs/frankenphp-worker.php" "$out/public/"
# bootstrap/cache в образе не пишется, хранилище — LARAVEL_STORAGE_PATH.
APP_KEY=base64:$(head -c 32 /dev/zero | base64) php_host "$out/artisan" package:discover >"$dl/discover.log" 2>&1 ||
    { tail -20 "$dl/discover.log" >&2; exit 1; }
rm -rf "$out"/{tests,.github,storage} "$out"/.env*
echo "$out"
