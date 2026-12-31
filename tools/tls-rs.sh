#!/usr/bin/env bash
# Собирает терминатор TLS на Rust (userland/tls-rs: rustls + mio) статическим
# ELF для слоя Linux WS-OS и печатает путь к нему. Зависимости — из кэша cargo
# (--offline; первый раз без него: TLS_RS_ONLINE=1); их нет — код 3.
#   В rootfs: TLS_BIN=$(tools/tls-rs.sh) tools/bun-rootfs.sh → /bin/wsos-tls;
#   в манифесте: command = ["/bin/wsos-tls"].
#   Рядом собираются клиент ACME wsos-acme и шлюз исходящего HTTP wsos-out
#   (bun-rootfs.sh → /bin).
set -euo pipefail
cd "$(dirname "$0")/.."
target=${WSOS_TLS_TARGET_DIR:-${WSOS_TARGET_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/target}/tls}
offline=--offline
[[ ${TLS_RS_ONLINE:-0} == 1 ]] && offline=
# Код 3 — нет зависимостей, а не ошибка в коде: тесты на это пропускаются, а на
# несобравшийся код — нет.
[[ -z $offline ]] || cargo metadata -q --offline --locked --format-version 1 --filter-platform x86_64-unknown-linux-gnu \
    --manifest-path userland/tls-rs/Cargo.toml >/dev/null || { echo "нет зависимостей tls-rs в кэше cargo (TLS_RS_ONLINE=1)" >&2; exit 3; }
# Те же исходники дают те же байты в любой папке (tools/test-tls-same.sh): файл
# wsos-out сверяет сервер, и выпуск из CI не должен отличаться от собранного дома.
flags=(-Ctarget-feature=+crt-static "--remap-path-prefix=$PWD=/ws-os"
    "--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
    "--remap-path-prefix=$(rustc --print sysroot)=/rust")
CARGO_ENCODED_RUSTFLAGS=$(IFS=$'\x1f'; echo "${flags[*]}") RUSTC_WRAPPER=$PWD/tools/rustc-same.sh cargo build -q $offline --release \
    --manifest-path userland/tls-rs/Cargo.toml --target x86_64-unknown-linux-gnu --target-dir "$target" >&2
echo "$target/x86_64-unknown-linux-gnu/release/wsos-tls"
