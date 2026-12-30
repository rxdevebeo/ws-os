#!/usr/bin/env bash
# Скачивает Bun под glibc для базы LIBC=glibc (tools/bun-rootfs.sh, образ
# wsos-dev) и сверяет с закреплённой суммой → ~/.cache/wsos/bun/bun-linux-x64/bun.
# Библиотеки glibc берутся из этой Linux-системы. Версия — та же, что у сборки
# под musl (tools/fetch-musl.sh); обновляются вместе.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN_VERSION=1.4.5
BUN_GLIBC_SHA256=94559b3b528995a49452f9f2404cec74f2efd7d06e0a000a8cd214b02c3666eb
[[ ${1:-} == --print-pins ]] && { echo "bun-glibc $BUN_VERSION $BUN_GLIBC_SHA256"; exit 0; }
out=${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun
# Скачанное — недоверенные данные: свой новый каталог, разбор — python3 -I.
dl=$(mktemp -d)
trap 'rm -rf "$dl"' EXIT
curl --proto '=https' --tlsv1.2 -sSfL -o "$dl/bun.zip" \
    "https://github.com/oven-sh/bun/releases/download/bun-v$BUN_VERSION/bun-linux-x64.zip"
echo "$BUN_GLIBC_SHA256  $dl/bun.zip" | sha256sum -c --quiet ||
    { echo "bun $BUN_VERSION glibc: сумма не совпадает с закреплённой" >&2; exit 1; }
rm -rf "${out:?}/bun-linux-x64"
mkdir -p "$out"
python3 -I -m zipfile -e "$dl/bun.zip" "$out"
chmod +x "$out/bun-linux-x64/bun"
# По нему tools/cache-check.sh видит, та ли версия в кэше.
mv "$dl/bun.zip" "$out/bun-linux-x64.zip"
echo "bun: $out/bun-linux-x64/bun"
