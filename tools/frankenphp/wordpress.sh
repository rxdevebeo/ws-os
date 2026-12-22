#!/usr/bin/env bash
# WordPress (tools/php/wordpress.sh) для режима worker FrankenPHP: добавляет
# обязательный плагин userland/frankenphp/wordpress/wsos-worker.php.
#
#   tools/frankenphp/wordpress.sh КАТАЛОГ
set -euo pipefail
cd "$(dirname "$0")/../.."
out=$(tools/php/wordpress.sh "${1:?каталог}")
mkdir -p "$out/wp-content/mu-plugins"
cp userland/frankenphp/wordpress/wsos-worker.php "$out/wp-content/mu-plugins/"
echo "$out"
