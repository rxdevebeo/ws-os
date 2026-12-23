#!/usr/bin/env bash
# Скачивает FrankenPHP — официальный статический файл под
# musl: Caddy и PHP с потоками (ZTS), 182 МБ → ~/.cache/wsos/dl-frankenphp.
# Обновление версии — отдельный коммит: версия и сумма здесь, трасса
# (tools/frankenphp-trace.sh) и tools/test-frankenphp.sh.
set -euo pipefail
VERSION=1.14.1 SHA=9638b3e3c0378c200df266d8135b07d117194d25e2529cb47c6747a39a048806
[[ ${1:-} != --print-pins ]] || { echo "frankenphp $VERSION $SHA"; exit 0; }
dl=${XDG_CACHE_HOME:-$HOME/.cache}/wsos/dl-frankenphp
bin=$dl/frankenphp-$VERSION
mkdir -p "$dl"
if ! echo "$SHA  $bin" | sha256sum -c --status 2>/dev/null; then
    curl --proto '=https' --tlsv1.2 -sSfL -o "$bin.tmp" \
        "https://github.com/php/frankenphp/releases/download/v$VERSION/frankenphp-linux-x86_64"
    echo "$SHA  $bin.tmp" | sha256sum -c --quiet || { echo "FrankenPHP $VERSION: SHA-256 не совпадает с закреплённой" >&2; exit 1; }
    mv "$bin.tmp" "$bin"
fi
chmod 755 "$bin"
ln -sfn "frankenphp-$VERSION" "$dl/frankenphp"
echo "$dl/frankenphp"
