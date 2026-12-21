#!/usr/bin/env bash
# Сервис на ASP.NET Core (userland/dotnet) одним статическим файлом musl
# через NativeAOT — для профиля native. Собирается в chroot с Alpine без прав
# root: SDK, ILCompiler и статические библиотеки (SQLite, OpenSSL, brotli,
# zlib) — пакеты Alpine, NuGet не нужен. Готовое не пересобирается: результат
# хранится по исходникам и этому скрипту. Печатает путь к программе (имя
# файла — dotnet-app).
#
#   tools/dotnet/app.sh
set -euo pipefail
self=$(realpath "$0")
cd "$(dirname "$0")/../.."
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
out=$cache/dotnet
root=$out/root
ALPINE=3.24
MINIROOT=alpine-minirootfs-3.24.4-x86_64.tar.gz
MINIROOT_SHA256=cdaa38cb8de3537967ee5b6c9b6cd00cc962da2b018e6eea48696bb274923012
SDK=10.0.303-r4
RID=alpine.3.24-x64
mkdir -p "$out"

# inside КОМАНДА… — в chroot, от root своего пространства имён.
inside() {
    unshare -rmpf --kill-child bash -c 'mount --rbind /dev "$1/dev"; mount --rbind /proc "$1/proc"; r=$1; shift
        exec env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin HOME=/root LANG=C.UTF-8 DOTNET_CLI_TELEMETRY_OPTOUT=1 \
            DOTNET_NOLOGO=1 chroot "$r" "$@"' _ "$root" "$@" >&2
}

if [[ ! -e $out/tools.ok ]]; then
    [[ ! -e $root ]] || { echo "$root недособран: удалите его" >&2; exit 1; }
    curl --proto '=https' --tlsv1.2 -sSfL -o "$out/$MINIROOT" \
        "https://dl-cdn.alpinelinux.org/alpine/v$ALPINE/releases/x86_64/$MINIROOT"
    echo "$MINIROOT_SHA256  $out/$MINIROOT" | sha256sum -c --quiet
    mkdir "$root"
    tar -xzf "$out/$MINIROOT" -C "$root" --no-same-owner
    cp -L /etc/resolv.conf "$root/etc/resolv.conf"
    # Подписи пакетов сверяет apk ключами из закреплённого minirootfs.
    inside apk add --no-chown --no-progress "dotnet10-sdk=$SDK" "dotnet10-sdk-aot=$SDK" clang lld build-base \
        sqlite-static zlib-static openssl-libs-static brotli-static
    touch "$out/tools.ok"
fi
key=$(cat "$self" userland/dotnet/*.cs userland/dotnet/*.csproj | sha256sum | cut -c1-16)
bin=$out/$key/dotnet-app
if [[ ! -x $bin ]]; then
    rm -rf "$root/src" "$root/out"
    mkdir -p "$root/src"
    cp userland/dotnet/*.cs userland/dotnet/*.csproj "$root/src/"
    # Набор среды выполнения — из пакетов Alpine (RID alpine.3.24-x64).
    inside sh -ec "cd /src; dotnet publish -c Release -r $RID -o /out"
    if readelf -lW "$root/out/dotnet-app" | grep -q INTERP; then
        echo "dotnet-app: файл динамический" >&2
        exit 1
    fi
    mkdir -p "${bin%/*}"
    mv "$root/out/dotnet-app" "$bin"
    rm -rf "$root/src" "$root/out"
fi
echo "$bin"
