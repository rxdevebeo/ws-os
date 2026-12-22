#!/usr/bin/env bash
# Rootfs с FrankenPHP: /bin/frankenphp, настройки
# userland/frankenphp и php.ini в /etc/frankenphp, корневые сертификаты,
# часовые пояса. Печатает путь; код 3, если FrankenPHP не скачан
# (tools/fetch-frankenphp.sh).
# OpenSSL внутри FrankenPHP ищет openssl.cnf не там: нужна переменная
# OPENSSL_CONF=/etc/ssl/openssl.cnf, иначе не экспортируются ключи.
#   ROOTFS   каталог, по умолчанию $WSOS_TARGET_DIR/rootfs-frankenphp (пересоздаётся)
#   PHP_APP="КАТАЛОГ …"  сайты, которые войдут в образ как /app/ИМЯ
set -euo pipefail
cd "$(dirname "$0")/.."
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
built=${WSOS_TARGET_DIR:-$cache/target}
bin=$cache/dl-frankenphp/frankenphp
certs=$cache/dl-php/root/etc/ssl
rootfs=${ROOTFS:-$built/rootfs-frankenphp}
[[ -x $bin ]] || { echo "нет $bin (tools/fetch-frankenphp.sh)" >&2; exit 3; }
[[ -d $certs ]] || { echo "нет $certs (tools/fetch-php.sh)" >&2; exit 3; }
rm -rf "$rootfs"
mkdir -p "$rootfs"/{bin,tmp,app,etc/ssl,etc/frankenphp}
cp -L "$bin" "$rootfs/bin/frankenphp"
cp -a "$certs/certs" "$certs/cert.pem" "$certs/openssl.cnf" "$rootfs/etc/ssl/"
cp userland/frankenphp/{Caddyfile,*.caddy,*.closed,*.worker} userland/php/php.ini "$rootfs/etc/frankenphp/"
cp userland/frankenphp/wordpress/worker.php "$rootfs/etc/frankenphp/wordpress-worker.php"
cp userland/php/check.php "$rootfs/app/"
for app in ${PHP_APP:-}; do cp -a "$app" "$rootfs/app/$(basename "$app")"; done
tools/zoneinfo.sh "$rootfs"
tools/base-id.sh "$rootfs"
echo "$rootfs"
