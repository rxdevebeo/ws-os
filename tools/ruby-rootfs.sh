#!/usr/bin/env bash
# Rootfs с Ruby под musl: /usr/bin/ruby, его библиотека,
# jemalloc, корневые сертификаты, часовые пояса; приложение — в /app со своими
# пакетами (/app/vendor/bundle). Печатает путь.
#   ROOTFS    каталог, по умолчанию $WSOS_TARGET_DIR/rootfs-ruby (пересоздаётся)
#   RUBY_APP  каталог приложения; по умолчанию — проверочное (tools/ruby/app.sh).
#             Расширения его пакетов должны быть собраны под musl этой же
#             версией Ruby; библиотеки Alpine, которые им нужны, кладутся сами.
set -euo pipefail
app=${RUBY_APP:+$(realpath -e "$RUBY_APP")}
cd "$(dirname "$0")/.."
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
built=${WSOS_TARGET_DIR:-$cache/target}
rootfs=${ROOTFS:-$built/rootfs-ruby}
root=$(tools/ruby/app.sh)
rm -rf "$rootfs"
mkdir -p "$rootfs"/{etc/ssl,lib,tmp,data,usr/bin,usr/lib}
cp "$root/usr/bin/ruby" "$rootfs/usr/bin/"
cp -a "$root/usr/lib/ruby" "$rootfs/usr/lib/"
cp -a "$root"/etc/ssl/{certs,cert.pem,openssl.cnf} "$rootfs/etc/ssl/"
# Исходники на C, заголовки и объектные файлы нужны только при сборке.
tar -C "${app:-$root/app}" -cf - --exclude='*.[choa]' --exclude='*.cc' --exclude=./storage . |
    { mkdir "$rootfs/app"; tar -C "$rootfs/app" -xf -; }
ln -s /data "$rootfs/app/storage"
[[ -n $app ]] || cp tools/ruby/check.rb "$rootfs/app/"
cp -L "$root/lib/ld-musl-x86_64.so.1" "$rootfs/lib/"
ln -s ld-musl-x86_64.so.1 "$rootfs/lib/libc.musl-x86_64.so.1"
cp -L "$root/usr/lib/libjemalloc.so.2" "$rootfs/usr/lib/"
# Расширениям пакетов приложения на C++ их даёт система: база собирается без него.
cp -L "$root"/usr/lib/{libgcc_s.so.1,libstdc++.so.6} "$rootfs/usr/lib/"
# Библиотеки, которые называют программа и расширения, и их собственные.
while :; do
    missing=$(find "$rootfs" -type f \( -name '*.so' -o -name '*.so.*' -o -path '*/usr/bin/ruby' \) -exec readelf -d {} + 2>/dev/null |
        sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p' | sort -u |
        while read -r lib; do [[ -e $rootfs/lib/$lib || -e $rootfs/usr/lib/$lib ]] || echo "$lib"; done)
    [[ -n $missing ]] || break
    for lib in $missing; do
        from=$root/usr/lib/$lib
        [[ -e $from ]] || from=$root/lib/$lib
        [[ -e $from ]] || { echo "нет библиотеки $lib в $root" >&2; exit 1; }
        cp -L "$from" "$rootfs/usr/lib/$lib"
    done
done
tools/zoneinfo.sh "$rootfs"
# Без таблиц стран и поясов tzinfo не признаёт базу, и Rails не стартует.
cp "${ZONEINFO:-/usr/share/zoneinfo}"/{iso3166,zone,zone1970}.tab "$rootfs/usr/share/zoneinfo/"
tools/base-id.sh "$rootfs"
echo "$rootfs"
