#!/usr/bin/env bash
# Сервис на Java (userland/java) одним статическим файлом musl через GraalVM
# native-image — для профиля native. GraalVM CE и zlib из Alpine — по
# закреплённым суммам, в ~/.cache/wsos/dl-graal; компилятор C — musl-gcc из
# tools/fetch-native.sh. Сборка — около минуты, результат хранится по
# исходникам и этому скрипту. Печатает путь к программе (имя файла —
# java-app).
#
#   tools/java/app.sh
set -euo pipefail
self=$(realpath "$0")
cd "$(dirname "$0")/../.."
source tools/alpine.sh
TAG=graal-25.6.5.1
FILE=graalvm-community-jdk-25i6-25.0.5.1_linux-x64_bin.tar.gz
SHA=d792848db26f1602f0a5cf2cd9279d9a652d32ab450d891ce616c9ca67e359d0
ALPINE=v3.24
MAIN=("zlib-static 1.4-r0 3e02130f63e764b969f14ae62fe1f50b58436f709895c9d9fa2b7496c98a03b5")
[[ ${1:-} == --print-pins ]] && {
    echo "graalvm-ce $TAG $SHA"
    for p in "${MAIN[@]}"; do echo "alpine-$ALPINE $p"; done
    exit 0
}
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
cc=$cache/dl-native/bin/musl-gcc
[[ -x $cc ]] || { echo "нет musl-gcc (tools/fetch-native.sh)" >&2; exit 3; }
tools/cache-check.sh tools/fetch-native.sh "$cache/dl-native"
dl=$cache/dl-graal
key=$(cat "$self" userland/java/src/*.java | sha256sum | cut -c1-16)
bin=$cache/java/$key/java-app
if [[ ! -x $bin ]]; then
    if [[ ! -x $dl/$TAG/bin/native-image ]]; then
        mkdir -p "$dl"
        if ! echo "$SHA  $dl/$FILE" | sha256sum -c --status 2>/dev/null; then
            alpine_get "$dl/$FILE" "https://github.com/graalvm/graalvm-ce-builds/releases/download/$TAG/$FILE"
            echo "$SHA  $dl/$FILE" | sha256sum -c --quiet ||
                { echo "$FILE: SHA-256 не совпадает с закреплённой" >&2; exit 1; }
        fi
        rm -rf "$dl/$TAG.tmp"
        mkdir -p "$dl/$TAG.tmp"
        tar -xzf "$dl/$FILE" -C "$dl/$TAG.tmp" --strip-components=1
        mv "$dl/$TAG.tmp" "$dl/$TAG"
    fi
    [[ -f $dl/root/usr/lib/libz.a ]] || alpine_fetch "$dl" main "${MAIN[@]}"
    work=$cache/java/work
    rm -rf "$work"
    mkdir -p "$work/classes"
    "$dl/$TAG/bin/javac" -d "$work/classes" userland/java/src/*.java
    # Статический файл с musl: без загрузчика, которому нужен PROT_EXEC.
    (cd "$work" && "$dl/$TAG/bin/native-image" --static --libc=musl --native-compiler-path="$cc" \
        -H:CLibraryPath="$dl/root/usr/lib" --parallelism="${CARGO_BUILD_JOBS:-4}" \
        -cp classes -o java-app Main) >&2
    if readelf -lW "$work/java-app" | grep -q INTERP; then
        echo "java-app: файл динамический" >&2
        exit 1
    fi
    mkdir -p "${bin%/*}"
    mv "$work/java-app" "$bin"
    rm -rf "$work"
fi
echo "$bin"
