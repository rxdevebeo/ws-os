#!/usr/bin/env bash
# Drupal для WS-OS: закреплённый выпуск с drupal.org, сверка
# SHA-256, файлы сайта — ссылкой в /data/drupal/files. Модули, темы и свои
# настройки — до сборки: каталоги modules/ и themes/ результата и
# sites/default/settings.local.php, services.yml.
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
mkdir -p "$out/.wsos/static"
tar -xzf "$dl/drupal-$DRUPAL.tar.gz" -C "$out" --strip-components=1
# Тесты ядра на сайте не нужны: половина файлов.
find "$out/core" -depth -type d -name tests -exec rm -rf {} +
ln -s /data/drupal/files "$out/sites/default/files"
cp userland/php/drupal/settings.php "$out/sites/default/"
cp "$out/sites/default/default.services.yml" "$out/sites/default/services.yml"
cp userland/php/drupal/router.php "$out/"
cp -r userland/php/drupal/recipe "$out/recipes/wsos"
cp userland/php/{front,send,install}.php userland/php/drupal/setup.php userland/php/drupal/cron.php "$out/.wsos/"
# Каталог, который отдаёт входная точка: код Drupal (.module, .yml, .twig) лежит
# рядом с её css и js, поэтому сюда — только файлы для браузера.
(
    cd "$out"
    find core modules themes profiles -type f \( -name '*.css' -o -name '*.js' -o -name '*.mjs' -o -name '*.map' -o -name '*.svg' \
        -o -name '*.png' -o -name '*.jpg' -o -name '*.jpeg' -o -name '*.gif' -o -name '*.webp' -o -name '*.avif' -o -name '*.ico' \
        -o -name '*.woff' -o -name '*.woff2' -o -name '*.ttf' \) -print0 | xargs -0 cp --parents -l -t .wsos/static 2>/dev/null
    cp robots.txt .wsos/static/
)
echo "$out"
