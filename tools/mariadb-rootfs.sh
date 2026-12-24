#!/usr/bin/env bash
# Собирает rootfs с MariaDB и Bun (tools/test-mariadb.sh): сервер из
# официального выпуска без отладочных символов, библиотеки glibc этой
# Linux-системы, tools/mariadb/my.cnf и готовый каталог данных в /app/mysql-seed
# (его создаёт скрипт установки: на WS-OS ни shell, ни execve нет).
# Печатает путь к каталогу; код 3, если чего-то нет.
#   SEED_SQL  файл SQL для пустой базы: пользователи, права, таблицы
#   WITH_PHP=1  основа — tools/php-rootfs.sh (с его PHP_APP, WITH_BUN), а не Bun
#   MARIADB_SHARE=1  настройки и засев — в /share/mariadb (my.cnf, seed, seed.js,
#             seed.php), а не в /app: каталог приложения у манифеста свой. Засев
#             создаётся один раз и берётся из кэша: база выходит та же, и на
#             сервер она второй раз не заливается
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
missing=$(ldd "$base/bin/mariadbd" "$base/bin/mariadb" | grep "not found" || true)
[[ -z $missing ]] || { echo "нет библиотек: $missing" >&2; exit 3; }

if [[ ${WITH_PHP:-0} == 1 ]]; then rootfs=$(tools/php-rootfs.sh); else rootfs=$(tools/bun-rootfs.sh); fi
strip -o "$rootfs/bin/mariadbd" "$base/bin/mariadbd"
# Клиент — для заданий с ключом sql (консоль: sql, wsos sql).
strip -o "$rootfs/bin/mariadb" "$base/bin/mariadb"
mkdir -p "$rootfs/lib/x86_64-linux-gnu" "$rootfs/lib64" "$rootfs/share"
ldd "$base/bin/mariadbd" "$base/bin/mariadb" | awk '$3 ~ /^\// { print $3 }' | while read -r lib; do
    cp -L "$lib" "$rootfs/lib/x86_64-linux-gnu/"
done
cp -L /lib64/ld-linux-x86-64.so.2 "$rootfs/lib64/"
cp -r "$base/share/english" "$base/share/charsets" "$rootfs/share/"
printf 'root:x:0:0:root:/:/bin/false\n' >"$rootfs/etc/passwd"
log=out/mariadb-seed.log
mkdir -p out
if [[ ${MARIADB_SHARE:-0} == 1 ]]; then
    [[ -z ${SEED_SQL:-} ]] || { echo "SEED_SQL и MARIADB_SHARE вместе не бывают" >&2; exit 2; }
    share=$rootfs/share/mariadb
    mkdir -p "$share"
    cp tools/mariadb/my.cnf "$share/my.cnf"
    for ext in js php; do
        sed 's#/app/mysql-seed#/share/mariadb/seed#' "userland/$ext/mariadb-seed.$ext" >"$share/seed.$ext"
    done
    ready=$dl/seed-$version
    seed=$(mktemp -d "$dl/seed.XXXXXX")
    trap 'rm -rf -- "$seed"' EXIT
else
    cp tools/mariadb/my.cnf "$rootfs/app/my.cnf"
    ready=
    seed=$rootfs/app/mysql-seed
fi
if [[ -z $ready || ! -d $ready ]]; then
    "$base/scripts/mariadb-install-db" --no-defaults --basedir="$base" --datadir="$seed" \
        --innodb-log-file-size=32M --auth-root-authentication-method=normal --skip-test-db >"$log" 2>&1 ||
        { tail -20 "$log" >&2; exit 1; }
    # Установка заводит root без пароля и для 127.0.0.1, ::1 и имени машины
    # сборки: любая программа рядом вошла бы им по TCP мимо своих прав. Остаётся
    # root@localhost: при skip-name-resolve и без сокета под ним не войти.
    echo "DELETE FROM mysql.global_priv WHERE User = 'root' AND Host <> 'localhost';" |
        "$base/bin/mariadbd" --no-defaults --bootstrap --basedir="$base" --datadir="$seed" \
            --innodb-log-file-size=32M >"$log" 2>&1 || { tail -20 "$log" >&2; exit 1; }
    ! grep -q "ERROR" "$log" || { grep ERROR "$log" >&2; exit 1; }
fi
if [[ -n ${SEED_SQL:-} ]]; then
    # Сервер на время засева — без сети, SQL со стандартного ввода.
    "$base/bin/mariadbd" --no-defaults --bootstrap --basedir="$base" --datadir="$seed" \
        --innodb-log-file-size=32M <"$SEED_SQL" >"$log" 2>&1 || { tail -20 "$log" >&2; exit 1; }
    ! grep -q "ERROR" "$log" || { grep ERROR "$log" >&2; exit 1; }
fi
if [[ -n $ready ]]; then
    # Рядом мог закончить другой запуск: тогда его засев и остаётся.
    [[ -d $ready ]] || mv -T "$seed" "$ready" 2>/dev/null || [[ -d $ready ]]
    cp -r "$ready" "$share/seed"
fi
tools/base-id.sh "$rootfs"
echo "$rootfs"
