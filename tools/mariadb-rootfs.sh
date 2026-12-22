#!/usr/bin/env bash
# Собирает rootfs с MariaDB и Bun (tools/test-mariadb.sh): сервер из
# официального выпуска без отладочных символов, библиотеки glibc этой
# Linux-системы, tools/mariadb/my.cnf и готовый каталог данных в /app/mysql-seed
# (его создаёт скрипт установки: на WS-OS ни shell, ни execve нет).
# Печатает путь к каталогу; код 3, если чего-то нет.
#   SEED_SQL  файл SQL для пустой базы: пользователи, права, таблицы
#   WITH_PHP=1  основа — tools/php-rootfs.sh (с его PHP_APP, WITH_BUN), а не Bun
#   BUN       Bun под musl (tools/bun-rootfs.sh)
#   ROOTFS    каталог, по умолчанию $WSOS_TARGET_DIR/rootfs-mariadb (пересоздаётся)
set -euo pipefail
cd "$(dirname "$0")/.."
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
built=${WSOS_TARGET_DIR:-$cache/target}
export ROOTFS=${ROOTFS:-$built/rootfs-mariadb}
version=12.3.4
name=mariadb-$version-linux-systemd-x86_64
sum=26868ab54e3fffa822ffe433537e9c6dde0bdaa45f45a83ef43bd72e29b58baa
dl=$cache/mariadb
if [[ ! -x $dl/x/$name/bin/mariadbd ]]; then
    mkdir -p "$dl/x"
    if [[ ! -f $dl/$name.tar.gz ]]; then
        curl -fsSL --proto '=https' -o "$dl/$name.part" \
            "https://archive.mariadb.org/mariadb-$version/bintar-linux-systemd-x86_64/$name.tar.gz" ||
            { echo "не удалось скачать $name" >&2; exit 3; }
        mv -f -- "$dl/$name.part" "$dl/$name.tar.gz"
    fi
    echo "$sum  $dl/$name.tar.gz" | sha256sum -c --quiet - >&2 || { echo "сумма $name не совпала" >&2; exit 3; }
    tar -xzf "$dl/$name.tar.gz" -C "$dl/x"
fi
base=$dl/x/$name
missing=$(ldd "$base/bin/mariadbd" | grep "not found" || true)
[[ -z $missing ]] || { echo "нет библиотек: $missing" >&2; exit 3; }

if [[ ${WITH_PHP:-0} == 1 ]]; then rootfs=$(tools/php-rootfs.sh); else rootfs=$(tools/bun-rootfs.sh); fi
strip -o "$rootfs/bin/mariadbd" "$base/bin/mariadbd"
mkdir -p "$rootfs/lib/x86_64-linux-gnu" "$rootfs/lib64" "$rootfs/share"
ldd "$base/bin/mariadbd" | awk '$3 ~ /^\// { print $3 }' | while read -r lib; do
    cp -L "$lib" "$rootfs/lib/x86_64-linux-gnu/"
done
cp -L /lib64/ld-linux-x86-64.so.2 "$rootfs/lib64/"
cp -r "$base/share/english" "$base/share/charsets" "$rootfs/share/"
printf 'root:x:0:0:root:/:/bin/false\n' >"$rootfs/etc/passwd"
cp tools/mariadb/my.cnf "$rootfs/app/my.cnf"

seed=$rootfs/app/mysql-seed
log=out/mariadb-seed.log
mkdir -p out
"$base/scripts/mariadb-install-db" --no-defaults --basedir="$base" --datadir="$seed" \
    --innodb-log-file-size=32M --auth-root-authentication-method=normal --skip-test-db >"$log" 2>&1 ||
    { tail -20 "$log" >&2; exit 1; }
if [[ -n ${SEED_SQL:-} ]]; then
    # Сервер на время засева — без сети, SQL со стандартного ввода.
    "$base/bin/mariadbd" --no-defaults --bootstrap --basedir="$base" --datadir="$seed" \
        --innodb-log-file-size=32M <"$SEED_SQL" >"$log" 2>&1 || { tail -20 "$log" >&2; exit 1; }
    ! grep -q "ERROR" "$log" || { grep ERROR "$log" >&2; exit 1; }
fi
tools/base-id.sh "$rootfs"
echo "$rootfs"
