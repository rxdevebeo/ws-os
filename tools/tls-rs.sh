#!/usr/bin/env bash
# Собирает терминатор TLS на Rust (userland/tls-rs: rustls + mio) статическим
# ELF для слоя Linux WS-OS и печатает путь к нему. Зависимости — из кэша cargo
# (--offline; первый раз без него: TLS_RS_ONLINE=1).
#   В rootfs: TLS_BIN=$(tools/tls-rs.sh) tools/bun-rootfs.sh → /bin/wsos-tls;
#   в манифесте: command = ["/bin/wsos-tls"].
#   Рядом собираются клиент ACME wsos-acme и шлюз исходящего HTTP wsos-out
#   (bun-rootfs.sh → /bin).
set -euo pipefail
cd "$(dirname "$0")/.."
target=${WSOS_TLS_TARGET_DIR:-${WSOS_TARGET_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/target}/tls}
offline=--offline
[[ ${TLS_RS_ONLINE:-0} == 1 ]] && offline=
RUSTFLAGS="-C target-feature=+crt-static" cargo build -q $offline --release \
    --manifest-path userland/tls-rs/Cargo.toml --target x86_64-unknown-linux-gnu --target-dir "$target" >&2
echo "$target/x86_64-unknown-linux-gnu/release/wsos-tls"
