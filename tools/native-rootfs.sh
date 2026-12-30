#!/usr/bin/env bash
# Rootfs со статическими программами для профиля native:
# /bin/native — сервис на axum с SQLite (userland/native), собирается здесь;
# других файлов, кроме базы часовых поясов, им не нужно. Печатает путь.
# Нужны tools/fetch-native.sh и цель Rust x86_64-unknown-linux-musl; без них —
# код 3.
#   PROGRAMS  ещё программы через пробел (статические файлы) — в /bin
#   ROOTFS    каталог, по умолчанию $WSOS_TARGET_DIR/rootfs-native (пересоздаётся)
set -euo pipefail
cd "$(dirname "$0")/.."
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
built=${WSOS_TARGET_DIR:-$cache/target}
cc=$cache/dl-native/bin/musl-gcc
rootfs=${ROOTFS:-$built/rootfs-native}
[[ -x $cc ]] || { echo "нет musl-gcc (tools/fetch-native.sh)" >&2; exit 3; }
tools/cache-check.sh tools/fetch-native.sh "$cache/dl-native"
target=$built/native
(cd userland/native && CC_x86_64_unknown_linux_musl=$cc \
    cargo build --quiet --locked --release --target x86_64-unknown-linux-musl --target-dir "$target") >&2
rm -rf "$rootfs"
mkdir -p "$rootfs/bin" "$rootfs/etc" "$rootfs/tmp"
cp "$target/x86_64-unknown-linux-musl/release/wsos-native-demo" "$rootfs/bin/native"
for p in ${PROGRAMS:-}; do
    name=$(basename "$p")
    # vaultwarden-1.37.5-СУММА → vaultwarden
    cp "$p" "$rootfs/bin/${name%%-[0-9]*}"
done
for f in "$rootfs"/bin/*; do
    if grep -q INTERP <<<"$(readelf -lW "$f")"; then
        echo "$f: динамическая программа, профилю native нужна статическая" >&2
        exit 1
    fi
done
tools/zoneinfo.sh "$rootfs"
tools/base-id.sh "$rootfs"
echo "$rootfs"
