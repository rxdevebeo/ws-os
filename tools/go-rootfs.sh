#!/usr/bin/env bash
# Собирает rootfs с программами на Go из официальных выпусков (этап 12):
# nats-server, caddy, litestream — статические, без cgo, в /bin. Основа —
# rootfs Bun (tools/bun-rootfs.sh: Bun под musl для публикатора проверки,
# база часовых поясов), в /app — userland/go. Печатает путь к каталогу.
#
# Архивы выпусков — в ~/.cache/wsos/stack/dl (их скачал tools/stack-trace.sh);
# нет архива — скачивается с GitHub. SHA-256 каждого архива закреплён ниже
# (сверен с файлом сумм выпуска 4 декабря 2026): другой архив
# под тем же именем — ошибка, не подмена.
#   BUN     Bun под musl (по умолчанию ~/.cache/wsos/bun-musl/...)
#   ROOTFS  каталог, по умолчанию $WSOS_TARGET_DIR/rootfs-go (пересоздаётся)
set -euo pipefail
cd "$(dirname "$0")/.."
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
built=${WSOS_TARGET_DIR:-$cache/target}
dl=$cache/stack/dl
export ROOTFS=${ROOTFS:-$built/rootfs-go}
# имя в кэше, SHA-256, адрес, путь программы в архиве
releases=(
    "nats.tgz 32e18c1e78d7ef4f86e483070eef3abb2647c3d4d67e29668077c7ad81da0797 https://github.com/nats-io/nats-server/releases/download/v2.15.3/nats-server-v2.15.3-linux-amd64.tar.gz nats-server-v2.15.3-linux-amd64/nats-server"
    "caddy.tgz 5b8cb7faf8726a2028ad96a66e54e6e81e8f361bc6175e5d22bbd997cc5177fb https://github.com/caddyserver/caddy/releases/download/v2.11.9/caddy_2.11.9_linux_amd64.tar.gz caddy"
    "ls.tgz d3687b9fd0f2e9426bbd3da828429ff3f1dfc5c9b74d54fdf028e4ee510e7dea https://github.com/benbjohnson/litestream/releases/download/v0.5.18/litestream-0.5.18-linux-x86_64.tar.gz litestream"
)
mkdir -p "$dl"
for r in "${releases[@]}"; do
    read -r file sum url _ <<<"$r"
    if [[ ! -f $dl/$file ]]; then
        tmp=$(mktemp "$dl/$file.XXXXXX")
        if ! curl -fsSL --proto '=https' -o "$tmp" "$url"; then
            rm -f -- "$tmp"
            echo "не удалось скачать $file" >&2
            exit 3
        fi
        mv -f -- "$tmp" "$dl/$file"
    fi
    echo "$sum  $dl/$file" | sha256sum -c --quiet - || { echo "сумма $file не совпала с закреплённой" >&2; exit 3; }
done
rootfs=$(tools/bun-rootfs.sh)
for r in "${releases[@]}"; do
    read -r file _ _ member <<<"$r"
    tar -xzf "$dl/$file" -O "$member" >"$rootfs/bin/${member##*/}"
    chmod 755 "$rootfs/bin/${member##*/}"
done
cp -r userland/go/. "$rootfs/app/"
echo "$rootfs"
