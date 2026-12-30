#!/usr/bin/env bash
# Собирает rootfs с Node.js: /bin/node, библиотеки Alpine (musl,
# OpenSSL, ICU со всеми языками), база часовых поясов; userland/node — в /app.
# Основа — tools/bun-rootfs.sh без самого Bun. Печатает путь к каталогу; код 3,
# если Node.js нет (tools/fetch-node.sh).
#   ROOTFS    каталог, по умолчанию $WSOS_TARGET_DIR/rootfs-node (пересоздаётся)
#   WITH_BUN=1  оставить и Bun со скриптами userland/js
#   TLS_BIN   терминатор TLS — как у tools/bun-rootfs.sh
set -euo pipefail
cd "$(dirname "$0")/.."
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
built=${WSOS_TARGET_DIR:-$cache/target}
node=$cache/dl-node/root
[[ -x $node/usr/bin/node ]] || { echo "нет $node/usr/bin/node (tools/fetch-node.sh)" >&2; exit 3; }
tools/cache-check.sh tools/fetch-node.sh "$cache/dl-node"
rootfs=$(LIBC=musl ROOTFS=${ROOTFS:-$built/rootfs-node} tools/bun-rootfs.sh)
if [[ ${WITH_BUN:-0} != 1 ]]; then
    rm -f "$rootfs/bin/bun" "$rootfs"/app/*.js
fi
cp -a "$node/usr/lib/." "$rootfs/usr/lib/"
[[ ! -d $node/lib ]] || cp -a "$node/lib/." "$rootfs/lib/"
mkdir -p "$rootfs/usr/share" "$rootfs/etc/ssl"
cp -a "$node/usr/share/icu" "$rootfs/usr/share/"
cp "$node/etc/ssl/openssl.cnf" "$rootfs/etc/ssl/"
cp "$node/usr/bin/node" "$rootfs/bin/node"
cp -r userland/node/. "$rootfs/app/"
tools/base-id.sh "$rootfs"
echo "$rootfs"
