#!/usr/bin/env bash
# Собирает rootfs с Bun для слоя Linux, скрипты из userland/js — в /app.
# Печатает путь к каталогу; код 3, если Bun или библиотек нет.
#   LIBC    musl (по умолчанию, основная сборка): Bun под musl и библиотеки
#           Alpine (musl, libstdc++, libgcc) из ~/.cache/wsos/dl-musl/root — их
#           скачивает и сверяет tools/fetch-musl.sh; glibc: Bun под glibc и
#           библиотеки glibc этой Linux-системы (ничего не скачивается)
#   BUN     путь к bun, по умолчанию ~/.cache/wsos/bun/bun-linux-x64/bun
#           (для musl — ~/.cache/wsos/bun-musl/bun-linux-x64-musl/bun)
#   ROOTFS  каталог, по умолчанию $WSOS_TARGET_DIR/rootfs-bun[-musl] (пересоздаётся)
#   TLS_BIN терминатор TLS на Rust (tools/tls-rs.sh) — в /bin/wsos-tls; клиент
#           ACME из той же сборки (wsos-acme рядом с ним) — в /bin/wsos-acme
#   NODE_MODULES  каталог node_modules — в /app
set -euo pipefail
cd "$(dirname "$0")/.."
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
built=${WSOS_TARGET_DIR:-$cache/target}
LIBC=${LIBC:-musl}
case $LIBC in
glibc)
    ours=$cache/bun/bun-linux-x64/bun
    rootfs=${ROOTFS:-$built/rootfs-bun} ;;
musl)
    ours=$cache/bun-musl/bun-linux-x64-musl/bun
    rootfs=${ROOTFS:-$built/rootfs-bun-musl}
    alpine=$cache/dl-musl/root
    [[ -e $alpine/lib/ld-musl-x86_64.so.1 ]] || { echo "нет библиотек Alpine в $alpine (tools/fetch-musl.sh)" >&2; exit 3; } ;;
*) echo "LIBC: glibc или musl" >&2; exit 2 ;;
esac
BUN=${BUN:-$ours}
[[ -x $BUN ]] || { echo "нет $BUN" >&2; exit 3; }
if [[ $LIBC == musl ]]; then
    # Свой Bun (BUN) или незакреплённый (tools/fetch-musl.sh) сверять не с чем.
    skip=()
    [[ $BUN == "$ours" && ${WSOS_BUN_UNPINNED:-0} != 1 ]] || mapfile -t skip < <(sed -n 's/^BUN_SHA256_[0-9_]*=//p' tools/fetch-musl.sh)
    tools/cache-check.sh tools/fetch-musl.sh "$cache/dl-musl" "${skip[@]}"
elif [[ $BUN == "$ours" ]]; then
    tools/cache-check.sh tools/fetch-bun-glibc.sh "$cache/bun"
fi
rm -rf "$rootfs"
mkdir -p "$rootfs/bin" "$rootfs/lib" "$rootfs/etc" "$rootfs/app" "$rootfs/tmp"
cp "$BUN" "$rootfs/bin/bun"
if [[ -n ${TLS_BIN:-} ]]; then
    cp "$TLS_BIN" "$rootfs/bin/wsos-tls"
    acme_bin=$(dirname "$TLS_BIN")/wsos-acme
    [[ -x $acme_bin ]] && cp "$acme_bin" "$rootfs/bin/wsos-acme"
    # Шлюз исходящего HTTP (docs/technical/EGRESS.md).
    out_bin=$(dirname "$TLS_BIN")/wsos-out
    [[ -x $out_bin ]] && cp "$out_bin" "$rootfs/bin/wsos-out"
fi
if [[ $LIBC == glibc ]]; then
    mkdir -p "$rootfs/lib/x86_64-linux-gnu" "$rootfs/lib64"
    for lib in ld-linux-x86-64.so.2 libc.so.6 libpthread.so.0 libdl.so.2 libm.so.6; do
        cp -L "/lib/x86_64-linux-gnu/$lib" "$rootfs/lib/x86_64-linux-gnu/"
    done
    # Нативные модули npm под glibc собраны на C++ (у базы musl они тоже есть).
    for lib in libstdc++.so.6 libgcc_s.so.1 librt.so.1; do
        [[ ! -e /lib/x86_64-linux-gnu/$lib ]] || cp -L "/lib/x86_64-linux-gnu/$lib" "$rootfs/lib/x86_64-linux-gnu/"
    done
    ln -s /lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 "$rootfs/lib64/ld-linux-x86-64.so.2"
else
    mkdir -p "$rootfs/usr/lib"
    cp -a "$alpine/lib/." "$rootfs/lib/"
    cp -a "$alpine/usr/lib/." "$rootfs/usr/lib/"
    # По этим двум файлам нативные модули npm выбирают сборку под musl:
    # detect-libc и napi-rs читают текст ldd, node-gyp-build ищет
    # alpine-release. Ни тот, ни другой никто не запускает.
    mkdir -p "$rootfs/usr/bin"
    printf '# musl libc: WS-OS has no ldd, native npm modules read this file\n' >"$rootfs/usr/bin/ldd"
    echo "WS-OS base with Alpine musl" >"$rootfs/etc/alpine-release"
fi
printf 'Hello from the WS-OS rootfs!\n' >"$rootfs/etc/motd"
# База часовых поясов (ключ timezone манифеста, localtime libc).
tools/zoneinfo.sh "$rootfs"
cp userland/js/*.js "$rootfs/app/"
[[ -z ${NODE_MODULES:-} ]] || cp -a "$NODE_MODULES" "$rootfs/app/node_modules"
tools/base-id.sh "$rootfs"
echo "$rootfs"
