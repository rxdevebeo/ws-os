#!/usr/bin/env bash
# Скачивает FrankenPHP → ~/.cache/wsos/dl-frankenphp:
#   frankenphp-gnu  официальный файл: Caddy и PHP с потоками (ZTS), 188 МБ.
#                Сборка под glibc: статическая под musl расширений не грузит, а
#                без своего расширения (userland/php/wsos_code.c) PHP выполнял
#                бы и файлы вне выпуска
#   lib/      glibc и libgcc из пакетов Debian 13 — их берёт образ
#   include/  заголовки PHP той же версии (configure исходников, нужен gcc)
# Обновление версии — отдельный коммит: версии и суммы здесь, трасса
# (tools/frankenphp-trace.sh) и tools/test-frankenphp.sh. Версия PHP — та, что
# называет `frankenphp version`: расширение другой ветки PHP не загрузит. Файл
# последнего выпуска авторы пересобирают: закреплять предпоследний.
set -euo pipefail
VERSION=1.14.1 SHA=1b381aae706f6c39c0c3f10d195c7a35a93c423e0c8890be35460789672b5c30
PHP=8.6.0 PHP_SHA=5f84beaa3d763aee1e4feed99bf54ec692c383b322e25626807b589238c3a087
# Архив Debian при обновлении удаляет прежние версии, снимок — нет.
# Выпуск Debian читает и tools/components.py: по нему аудит ищет уязвимости.
DEBIAN_RELEASE=13
DEBIAN=https://snapshot.debian.org/archive/debian/20261223T000000Z/pool/main
DEBS=(
    "g/glibc/libc6_2.41-12+deb13u6_amd64.deb e9bb3497fa0def62266ef6300d07ce830ef52d52922352723417d3719ef87f0e"
    "g/gcc-14/libgcc-s1_14.2.0-19_amd64.deb 3c71917b490d1a17aed43196a2787a256ecf060526cdb20216a74bedc061b150"
)
[[ ${1:-} != --print-pins ]] || {
    echo "frankenphp $VERSION $SHA"
    echo "frankenphp-php $PHP $PHP_SHA"
    for d in "${DEBS[@]}"; do echo "debian ${d##*/}"; done
    exit 0
}
dl=${XDG_CACHE_HOME:-$HOME/.cache}/wsos/dl-frankenphp
bin=$dl/frankenphp-$VERSION-gnu
mkdir -p "$dl"
get() { # get ФАЙЛ АДРЕС SHA256
    echo "$3  $1" | sha256sum -c --status 2>/dev/null && return
    curl --proto '=https' --tlsv1.2 -sSfL -o "$1.tmp" "$2"
    echo "$3  $1.tmp" | sha256sum -c --quiet || { echo "$2: SHA-256 не совпадает с закреплённой" >&2; exit 1; }
    mv "$1.tmp" "$1"
}
get "$bin" "https://github.com/php/frankenphp/releases/download/v$VERSION/frankenphp-linux-x86_64-gnu" "$SHA"
chmod 755 "$bin"

work=$(mktemp -d "$dl/work.XXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/lib"
for d in "${DEBS[@]}"; do
    read -r file sum <<<"$d"
    get "$dl/${file##*/}" "$DEBIAN/${file//+/%2B}" "$sum"
    dpkg-deb -x "$dl/${file##*/}" "$work/deb"
done
for lib in ld-linux-x86-64.so.2 libc.so.6 libdl.so.2 libm.so.6 libpthread.so.0 libresolv.so.2 librt.so.1 libutil.so.1 \
    libgcc_s.so.1 libnss_dns.so.2 libnss_files.so.2; do
    cp -L "$work/deb/usr/lib/x86_64-linux-gnu/$lib" "$work/lib/"
done
rm -rf "$dl/lib"
mv "$work/lib" "$dl/lib"

# Заголовки зависят только от версии PHP и ключей: configure идёт минуту.
if [[ $(cat "$dl/include/version" 2>/dev/null) != "$PHP" ]]; then
    get "$dl/php-$PHP.tar.xz" "https://www.php.net/distributions/php-$PHP.tar.xz" "$PHP_SHA"
    tar -xJf "$dl/php-$PHP.tar.xz" -C "$work"
    # Ключи — те, что меняют устройство структур PHP (`frankenphp php-cli -i`).
    (cd "$work/php-$PHP" && ./configure --prefix="$work/out" --disable-all --enable-zts --disable-zend-signals \
        --enable-zend-max-execution-timers && make install-headers) >"$dl/configure.log" 2>&1 ||
        { tail -5 "$dl/configure.log" >&2; exit 1; }
    echo "$PHP" >"$work/out/include/php/version"
    rm -rf "$dl/include"
    mv "$work/out/include/php" "$dl/include"
fi
ln -sfn "${bin##*/}" "$dl/frankenphp-gnu"
echo "$dl/frankenphp-gnu"
