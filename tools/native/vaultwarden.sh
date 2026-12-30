#!/usr/bin/env bash
# Vaultwarden одним статическим файлом под musl для профиля native:
# исходники выпуска с закреплённой суммой (она же — в рецепте
# Alpine 3.24), SQLite и OpenSSL — внутри файла. Готовый пакет Alpine
# динамический, под native он не запустится. Сборка — минуты, результат
# хранится по версии, тулчейну и этому скрипту. Печатает путь к программе.
# Нужны tools/fetch-native.sh и цель Rust x86_64-unknown-linux-musl.
#
#   tools/native/vaultwarden.sh
set -euo pipefail
self=$(realpath "$0")
cd "$(dirname "$0")/../.."
VERSION=1.37.5
SHA=2f55868fb878026c9b8b4fef224800ff5cb9f09246dbba9a304375427500f3c0a66becbe522f1eca3e39bfc831e938922b5ddbdc9a9915691fe5ff92664d186b
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
cc=$cache/dl-native/bin/musl-gcc
[[ -x $cc ]] || { echo "нет musl-gcc (tools/fetch-native.sh)" >&2; exit 3; }
tools/cache-check.sh tools/fetch-native.sh "$cache/dl-native"
toolchain=$(awk -F'"' '/^channel/ { print $2 }' rust-toolchain.toml)
key=$(cat "$self" <(echo "$toolchain") | sha256sum | cut -c1-16)
dir=$cache/vaultwarden
bin=$dir/vaultwarden-$VERSION-$key
if [[ ! -x $bin ]]; then
    mkdir -p "$dir"
    archive=$dir/vaultwarden-$VERSION.tar.gz
    if ! echo "$SHA  $archive" | sha512sum -c --status 2>/dev/null; then
        curl --proto '=https' --tlsv1.2 -sSfL -o "$archive" \
            "https://github.com/dani-garcia/vaultwarden/archive/refs/tags/$VERSION.tar.gz"
        echo "$SHA  $archive" | sha512sum -c --quiet ||
            { echo "vaultwarden $VERSION: SHA-512 не совпадает с закреплённой" >&2; exit 1; }
    fi
    rm -rf "$dir/src"
    mkdir -p "$dir/src"
    tar -xzf "$archive" -C "$dir/src" --strip-components=1
    # Тулчейн — проекта, а не из rust-toolchain.toml выпуска.
    (cd "$dir/src" && VW_VERSION=$VERSION RUSTUP_TOOLCHAIN=$toolchain \
        CC_x86_64_unknown_linux_musl=$cc CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static" \
        cargo build --locked --release --features sqlite,vendored_openssl \
        --target x86_64-unknown-linux-musl --target-dir "$dir/target") >&2
    cp "$dir/target/x86_64-unknown-linux-musl/release/vaultwarden" "$bin.tmp"
    # Загрузчик в файле — значит, он динамический.
    if readelf -lW "$bin.tmp" | grep -q INTERP; then
        echo "vaultwarden: файл динамический" >&2
        exit 1
    fi
    mv "$bin.tmp" "$bin"
fi
echo "$bin"
