#!/usr/bin/env bash
# Собирает rootfs с PHP: /bin/php, расширения, библиотеки Alpine
# (musl), корневые сертификаты, часовые пояса; userland/php/php.ini — в
# /etc/php84, расширение wsos_code (код только из выпуска), check.php — в /app. Основа — tools/bun-rootfs.sh без самого Bun.
# Печатает путь к каталогу; код 3, если PHP нет (tools/fetch-php.sh).
#   ROOTFS    каталог, по умолчанию $WSOS_TARGET_DIR/rootfs-php (пересоздаётся)
#   WITH_BUN=1     оставить и Bun со скриптами userland/js
#   PHP_APP="КАТАЛОГ …"  сайты, которые войдут в образ как /app/ИМЯ
#   TLS_BIN   терминатор TLS — как у tools/bun-rootfs.sh
set -euo pipefail
cd "$(dirname "$0")/.."
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
built=${WSOS_TARGET_DIR:-$cache/target}
php=$cache/dl-php/root
[[ -x $php/usr/bin/php84 ]] || { echo "нет $php/usr/bin/php84 (tools/fetch-php.sh)" >&2; exit 3; }
tools/cache-check.sh tools/fetch-php.sh "$cache/dl-php"
rootfs=$(LIBC=musl ROOTFS=${ROOTFS:-$built/rootfs-php} tools/bun-rootfs.sh)
if [[ ${WITH_BUN:-0} != 1 ]]; then
    rm -f "$rootfs/bin/bun" "$rootfs"/app/*.js
fi
mkdir -p "$rootfs/usr/lib" "$rootfs/usr/share" "$rootfs/etc/ssl"
cp -a "$php/usr/lib/." "$rootfs/usr/lib/"
[[ ! -d $php/lib ]] || cp -a "$php/lib/." "$rootfs/lib/"
cp -a "$php/usr/share/icu" "$rootfs/usr/share/"
cp -a "$php/etc/ssl/certs" "$php/etc/ssl/cert.pem" "$php/etc/ssl/openssl.cnf" "$rootfs/etc/ssl/"
cp -a "$php/etc/php84" "$rootfs/etc/"
cp userland/php/php.ini "$rootfs/etc/php84/php.ini"
cp "$php/usr/bin/php84" "$rootfs/bin/php"
tools/php-ext.sh "$rootfs/usr/lib/php84/modules/wsos_code.so"
# Последним: проверка стоит перед обработчиком phar и видит запрошенный путь.
echo "extension=wsos_code" >"$rootfs/etc/php84/conf.d/zz_wsos_code.ini"
cp userland/php/check.php userland/php/mariadb-seed.php "$rootfs/app/"
for app in ${PHP_APP:-}; do cp -a "$app" "$rootfs/app/$(basename "$app")"; done
tools/base-id.sh "$rootfs"
echo "$rootfs"
