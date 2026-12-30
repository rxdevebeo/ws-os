# Пакеты Alpine по закреплённым версиям и суммам; подключают tools/fetch-*.sh.
#
#   alpine_fetch КАТАЛОГ РЕПОЗИТОРИЙ "имя версия sha256"...
#
# Скачивает пакеты из ветки $ALPINE и распаковывает в КАТАЛОГ/root. Сверяет
# SHA-256 файла с закреплённой, SHA-1 управляющей части — с индексом APKINDEX,
# SHA-256 данных — с datahash в пакете (tools/apk.py).
alpine_fetch() {
    local dl=$1 repo=$2 idx=$1/alpine/$2 url p v sum current pin tools apks=()
    shift 2
    tools=$(dirname "${BASH_SOURCE[0]}")
    url=https://dl-cdn.alpinelinux.org/alpine/$ALPINE/$repo/x86_64
    mkdir -p "$idx" "$dl/root"
    alpine_get "$idx/APKINDEX.tar.gz" "$url/APKINDEX.tar.gz"
    tar -xzf "$idx/APKINDEX.tar.gz" -C "$idx" 2>/dev/null || true
    for pin in "$@"; do
        read -r p v sum <<<"$pin"
        current=$(awk -v p="$p" '/^P:/ { name = substr($0, 3) } /^V:/ { if (name == p) { print substr($0, 3); exit } }' "$idx/APKINDEX")
        [[ $current == "$v" ]] ||
            { echo "Alpine $ALPINE/$repo: $p $v больше нет в репозитории (там ${current:-ничего}); обновите версию и сумму в $0 и image.lock" >&2; return 1; }
        alpine_get "$idx/$p-$v.apk" "$url/$p-$v.apk"
        echo "$sum  $idx/$p-$v.apk" | sha256sum -c --quiet ||
            { echo "$p-$v.apk: SHA-256 не совпадает с закреплённой" >&2; return 1; }
        apks+=("$idx/$p-$v.apk")
    done
    python3 -I "$tools/apk.py" verify "$idx/APKINDEX" "${apks[@]}"
    python3 -I "$tools/apk.py" extract "$dl/root" "${apks[@]}"
}
# cache_replace НОВЫЙ КАТАЛОГ — ставит скачанное на место прежнего.
cache_replace() {
    chmod 755 "$1"
    rm -rf "${2:?}"
    mv "$1" "$2"
}
alpine_get() { curl --proto '=https' --tlsv1.2 -sSfL -o "$1" "$2"; }
