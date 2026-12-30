#!/usr/bin/env bash
# Скачивает Node.js (LTS, сборка Alpine под musl) с библиотеками и сверяет их:
# SHA-256 файла пакета — с закреплённой суммой, SHA-1 управляющей части — с
# индексом APKINDEX, SHA-256 данных — с datahash в пакете (tools/apk.py) →
# ~/.cache/wsos/dl-node/root. musl, libgcc и libstdc++ — из tools/fetch-musl.sh
# той же ветки Alpine.
#
# Обновление версий — отдельный коммит: новые версии и суммы здесь, затем
# tools/lock.sh, трасса (tools/node-trace.sh) и tools/test-node.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/alpine.sh
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
ALPINE=v3.24
NODE_PACKAGES=(
    "nodejs 24.24.0-r0 00cc8198fdae4ca549f3e88cc70f9154426d0d21c13c9538521915df2751a224"
    "ada-libs 4.0.0-r0 8e67ac4e73afcae75033dd36efdf9ae257b4acebc17afe5af672dac9987e4591"
    "brotli-libs 1.2.1-r0 62a7e37e43bbfc1f8525a00ad2125fd5897135dc93b849733884cb78ffd8e26c"
    "c-ares 1.34.9-r0 3539a3e11c1ef1516117d8179a546ac882086e94e0d78ad51d687b3fa2b3b5f2"
    "icu-data-full 78.1-r0 10d50d0bc39e4d702ad54c5b52e4721fda07cd7e9702938ee64d126aefcf42b5"
    "icu-libs 78.1-r0 ef9a3035f23886cf0da5869902c736a775cf3db151ae1ab7f1406e2a0f84bd64"
    "libcrypto3 3.5.10-r0 4d83ddbbfb98473a7a203abcef0388a1ded210d9e08d9605cc3efb1f5904c817"
    "libssl3 3.5.10-r0 f854b75592662f5cf4057386deda2af70b88cf24c688ab516c45bb08039534a4"
    "nghttp2-libs 1.70.0-r0 f0c4014eb2f10308dcdfd84cd49c121673c7b78cb8182b6e7a1388d8ae112a3b"
    "simdjson 4.2.4-r0 b57ae504ace2b17f62da0de606d1d982d4a35ba9e3dd589c8a37f1444f84f535"
    "simdutf 9.0.0-r0 5d286fce7f98524973e72a1e50a89dfc2043d37565b9ee5266968c5ee64e20c6"
    "sqlite-libs 3.54.1-r1 62a785ac27234323eff314f85dde8ab5f90b5a85874d7823e796707a77b209e5"
    "zlib 1.4-r0 7b05bc778b8b25cd880835b40114182bd4d1581717504d0129c810c0a14291cb"
    "zstd-libs 1.6.0-r1 69243fd7b0633f20fee47ccf566ecfe2802a7a9d18700f10abc54aa8060774ab"
)
[[ ${1:-} == --print-pins ]] && {
    for p in "${NODE_PACKAGES[@]}"; do echo "alpine-$ALPINE $p"; done
    exit 0
}
# Рядом, а кэш подменяется в конце: оборвавшаяся закачка его не портит.
mkdir -p "$cache"
dl=$(mktemp -d "$cache/dl-node.XXXXXX")
trap 'rm -rf "$dl"' EXIT
alpine_fetch "$dl" main "${NODE_PACKAGES[@]}"
cache_replace "$dl" "$cache/dl-node"
echo "node: $cache/dl-node/root/usr/bin/node"
