#!/usr/bin/env bash
# Drupal для WS-OS: закреплённый выпуск с drupal.org, сверка
# SHA-256, каталог сайта — ссылкой в /data/drupal. Модули и темы — до сборки:
# каталоги modules/ и themes/ результата.
#
#   tools/php/drupal.sh КАТАЛОГ
set -euo pipefail
cd "$(dirname "$0")/../.."
source tools/php/common.sh
out=${1:?каталог}
dl=$cache/dl-drupal
DRUPAL=11.5.1 DRUPAL_SHA=dd7d466c044ac4df18acd0fdc331513c18bd3297205ab218f43837ea8bbfdc21
get "drupal-$DRUPAL.tar.gz" "https://ftp.drupal.org/files/projects/drupal-$DRUPAL.tar.gz" "$DRUPAL_SHA"
rm -rf "$out"
mkdir -p "$out/.wsos"
tar -xzf "$dl/drupal-$DRUPAL.tar.gz" -C "$out" --strip-components=1
# Тесты ядра на сайте не нужны: половина файлов.
find "$out/core" -depth -type d -name tests -exec rm -rf {} +
mv "$out/sites/default" "$out/.wsos/site"
ln -s /data/drupal "$out/sites/default"
cp userland/php/drupal/router.php "$out/"
cp -r userland/php/drupal/recipe "$out/recipes/wsos"
cp userland/php/{front,install}.php userland/php/drupal/setup.php userland/php/drupal/cron.php "$out/.wsos/"
echo "$out"
