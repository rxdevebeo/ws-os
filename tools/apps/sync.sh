#!/usr/bin/env bash
# Готовит сервер служб стенда к прогону групп: рецепты, ключи консоли и
# выпусков, команда wsos, базы. Запускается из корня репозитория после
# tools/hetzner-apps.sh up; повторять после правки рецептов (--recipes — только
# рецепты).
#
#   tools/apps/sync.sh [--recipes | --base СРЕДА]    среда: bun (она и без ключа), php, node, python, ruby
set -euo pipefail
cd "$(dirname "$0")/../.."
source tools/env.sh
source tools/hetzner-apps.sh --library
db=$(address db)
tar -cf - tools manifests manifest/src/profile.rs userland/js/apps-stand.js userland/php | on "mkdir -p /srv/repo && tar -C /srv/repo --no-same-owner -xf - && ln -sfn /srv/repo/tools/apps/group.py /usr/local/bin/group.py && cp /srv/repo/tools/apps/{stand.sh,compose.yml} /srv/stand/"
[[ ${1:-} != --recipes ]] || exit 0
kind=bun
if [[ ${1:-} == --base ]]; then
    kind=${2:?среда}
else
    cargo build -q --release -p wsos-cli --target-dir "$WSOS_TARGET_DIR/host"
    on "umask 077; mkdir -p /srv/apps/keys /srv/apps/base"
    tar -C "$work/ssh" -cf - client known_hosts -C "$work" release | on "tar -C /srv/apps/keys --no-same-owner -xf -"
    tar -C "$WSOS_TARGET_DIR/host/release" -cf - wsos | on "tar -C /srv/apps --no-same-owner -xf -"
    # Сброс питания просит стенд, но токен облака остаётся здесь: сервер получает
    # только команду, которую этот сценарий исполняет по файлу-просьбе.
printf '#!/bin/sh\nrm -f /srv/apps/reset.done; touch /srv/apps/reset.ask\nfor i in $(seq 60); do [ -e /srv/apps/reset.done ] && exit 0; sleep 1; done\nexit 1\n' | on "cat >/srv/apps/reset && chmod 755 /srv/apps/reset"
fi
# Что запускает манифест, то runtime-rootfs.sh и кладёт в базу.
declare -A runs=([bun]="" [php]="/bin/php /bin/mariadbd" [node]="/bin/node" [python]="" [ruby]="/usr/bin/ruby")
cat manifests/apps-stand.toml >"$work/base-$kind.toml"
# Ruby с Bun в одном образе не собирается: Bun добавится на сервере.
[[ $kind != ruby ]] || sed -i '/bun/d' "$work/base-$kind.toml"
for p in ${runs[$kind]}; do echo "# \"$p\"" >>"$work/base-$kind.toml"; done
{ read -r layer; read -r app; } < <(tools/rootfs-layers.sh "$(PHP_APP='' BUN='' tools/runtime-rootfs.sh "$work/base-$kind.toml" | tail -1)")
if [[ $kind == php ]]; then
    # Засев и настройки MariaDB — общие у группы; соединений и памяти — на два десятка баз.
    tar -C "$app/app" -cf - mysql-seed my.cnf mariadb-seed.php | on "rm -rf /srv/apps/shared/mariadb; mkdir -p /srv/apps/shared/mariadb && cd /srv/apps/shared/mariadb && tar --no-same-owner -xf - &&
        mv mysql-seed seed && sed 's#/app/mysql-seed#/app/mariadb/seed#' mariadb-seed.php >seed.php && rm mariadb-seed.php && sed -i 's/^max_connections .*/max_connections = 150/; s/^innodb_buffer_pool_size .*/innodb_buffer_pool_size = 512M/; s/^innodb_flush_log_at_trx_commit .*/innodb_flush_log_at_trx_commit = 1/' my.cnf"
fi
# База Bun — та же, что в образе, плюс glibc для программ с cgo.
tar -C "$layer" -cf - . | on "rm -rf /srv/apps/base/$kind; mkdir -p /srv/apps/base/$kind && tar -C /srv/apps/base/$kind --no-same-owner -xf - && cd /srv/apps/base/$kind &&
    mkdir -p lib64 lib/x86_64-linux-gnu etc/ssl/certs && cp -L /lib64/ld-linux-x86-64.so.2 lib64/ &&
    cp -L /lib/x86_64-linux-gnu/{libc,libm,libresolv,libpthread,libdl,libnss_dns,libnss_files,libgcc_s}.so.* lib/x86_64-linux-gnu/ &&
    cat /etc/ssl/certs/ca-certificates.crt /srv/stand/tls/ca.pem >etc/ssl/certs/ca-certificates.crt && { [[ etc/ssl/cert.pem -ef etc/ssl/certs/ca-certificates.crt ]] || cp etc/ssl/certs/ca-certificates.crt etc/ssl/cert.pem; } &&
    mkdir -p etc/stand-ca && cp /srv/stand/tls/ca.pem etc/stand-ca/ca.pem && cp /srv/stand/tls/ca.pem etc/stand-ca.pem &&
    chmod -R a+rX etc && apt-get -qq install -y unzip bzip2 binutils file strace bubblewrap upx-ucl >/dev/null 2>&1; :"
if [[ $kind == php ]]; then
    # Расширения, которых нет в базе проекта, — из пакетов того же Alpine.
    on 'set -e; b=/srv/apps/base/php; docker run --rm -v "$b":/b alpine:3.23 sh -ec "
        apk add -q php84-pecl-redis php84-gmp php84-pecl-apcu php84-calendar php84-pgsql php84-bz2 php84-soap php84-pecl-imap php84-ldap php84-ftp php84-gettext php84-sysvsem php84-shmop php84-pecl-amqp
        for f in /etc/php84/conf.d/*.ini; do [ -e /b\$f ] || { cp \$f /b\$f; so=\$(sed -n s/^.*extension=//p \$f); cp /usr/lib/php84/modules/\${so%.so}.so /b/usr/lib/php84/modules/; echo \$so; }; done
        for so in /b/usr/lib/php84/modules/*.so; do ldd \$so 2>/dev/null | sed -n \"s/.*=> \(.*\) (.*/\1/p\"; done | sort -u | while read l; do n=\${l##*/}; [ -e /b/usr/lib/\$n ] || [ -e /b/lib/\$n ] || cp -L \$l /b/usr/lib/; done"'
fi
if [[ $kind == ruby ]]; then
    # Проба стенда — на Bun.
    on "cp -a --update=none /srv/apps/base/bun/. /srv/apps/base/ruby/ && chroot /srv/apps/base/ruby /bin/bun --version"
fi
if [[ $kind == python ]]; then
    # Питон и его библиотеки — из официального образа: пакеты рецептов ставятся им же.
    on 'set -e; b=/srv/apps/base/python; t=$(mktemp -d); c=$(docker create python:3.14-slim-trixie); docker export "$c" | tar -C "$t" -xf - usr/local usr/lib/x86_64-linux-gnu usr/lib64 etc/mime.types 2>/dev/null || true; docker rm "$c" >/dev/null
        rm -rf "$b"/lib64 "$b"/lib/x86_64-linux-gnu; mkdir -p "$b"/{lib64,lib/x86_64-linux-gnu,usr/local/bin,usr/local/lib}
        cp -L "$t"/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 "$b"/lib64/
        (cd "$t"/usr/lib/x86_64-linux-gnu && for f in *.so.*; do [ -f "$f" ] && cp -L "$f" "$b"/lib/x86_64-linux-gnu/; done)
        cp -L "$t"/usr/local/bin/python3.14 "$b"/usr/local/bin/; ln -sf python3.14 "$b"/usr/local/bin/python3
        cp -a "$t"/usr/local/lib/libpython3* "$t"/usr/local/lib/python3.14 "$b"/usr/local/lib/
        cd "$b"/usr/local/lib/python3.14 && rm -rf test idlelib tkinter turtledemo ensurepip lib2to3 config-* site-packages/*; mkdir -p site-packages
        docker run --rm -v "$b"/usr/local/lib/python3.14:/p python:3.14-slim-trixie python -m compileall -q -s /p -p /usr/local/lib/python3.14 --invalidation-mode unchecked-hash /p || true
        rm -rf "$t"; du -sh "$b"'
fi
echo база готова
