# Общее для сборки готовых систем на PHP (tools/php/*.sh): закреплённые
# скачивания. Подключается через source.
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
get() { # get ФАЙЛ АДРЕС SHA256 — в $dl
    [[ -f $dl/$1 ]] && echo "$3  $dl/$1" | sha256sum -c --status && return 0
    mkdir -p "$dl"
    curl --proto '=https' --tlsv1.2 -sSfL -o "$dl/$1" "$2"
    echo "$3  $dl/$1" | sha256sum -c --quiet
}
# php_host АРГУМЕНТЫ… — PHP образа (tools/fetch-php.sh) на этой Linux-машине,
# без chroot: загрузчик musl с библиотеками рядом. Для Composer и artisan.
php_host() {
    local php=$cache/dl-php/root musl=$cache/dl-musl/root ext
    [[ -x $php/usr/bin/php84 && -x $musl/lib/ld-musl-x86_64.so.1 ]] || { echo "нет PHP (tools/fetch-php.sh)" >&2; return 3; }
    mapfile -t ext < <(cat "$php"/etc/php84/conf.d/*.ini | grep -v opcache | sed -n 's/^extension=/-dextension=/p')
    ICU_DATA=$(dirname "$(find "$php/usr/share/icu" -name '*.dat' | head -1)") SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
        "$musl/lib/ld-musl-x86_64.so.1" --library-path "$php/usr/lib:$musl/lib:$musl/usr/lib" "$php/usr/bin/php84" \
        -n -d "extension_dir=$php/usr/lib/php84/modules" "${ext[@]}" -d memory_limit=1G "$@"
}
