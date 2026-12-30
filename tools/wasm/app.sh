#!/usr/bin/env bash
# WebAssembly для профиля native: проверочный HTTP-компонент WASI
# (userland/wasm) и wasmtime одним статическим файлом musl, без компилятора.
# Модуль переводится при сборке в байткод Pulley — его исполняет интерпретатор,
# поэтому исполняемая память не нужна. Исходники wasmtime — с crates.io по
# закреплённой сумме, его зависимости — по его же Cargo.lock.
#
# Печатает каталог с файлами wasmtime (сервер) и app.cwasm (модуль). Первая
# сборка — минуты, дальше результат берётся из ~/.cache/wsos/wasm.
#
#   tools/wasm/app.sh [КОМПОНЕНТ.wasm]
#   JIT=1   вместо байткода — машинный код (только для сравнения на Linux:
#           под native такой модуль не загрузится)
set -euo pipefail
self=$(realpath "$0")
component=${1:+$(realpath -e "$1")}
cd "$(dirname "$0")/../.."
# Ветка с долгой поддержкой (LTS). Новая версия — отдельный коммит с
# tools/test-wasm.sh: байткод и сервер должны быть из одного выпуска.
VERSION=48.0.12 SHA=ebf61dac5a35530640b7e7606b8b7850e9d50ea544509936fac1ff3844a8dc93
[[ ${1:-} != --print-pins ]] || { echo "wasmtime-cli $VERSION $SHA"; exit 0; }
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
cc=$cache/dl-native/bin/musl-gcc
[[ -x $cc ]] || { echo "нет musl-gcc (tools/fetch-native.sh)" >&2; exit 3; }
tools/cache-check.sh tools/fetch-native.sh "$cache/dl-native"
for t in x86_64-unknown-linux-musl wasm32-wasip2; do
    rustup target list --installed | grep -qx "$t" || { echo "нет цели Rust: rustup target add $t" >&2; exit 3; }
done
dl=$cache/dl-wasm
key=$(cat "$self" rust-toolchain.toml | sha256sum | cut -c1-16)
tools=$cache/wasm/$key
if [[ ! -x $tools/wasmtime || ! -x $tools/compiler ]]; then
    mkdir -p "$dl" "$tools"
    crate=$dl/wasmtime-cli-$VERSION.crate
    if ! echo "$SHA  $crate" | sha256sum -c --status 2>/dev/null; then
        curl --proto '=https' --tlsv1.2 -sSfL -o "$crate" "https://static.crates.io/crates/wasmtime-cli/wasmtime-cli-$VERSION.crate"
        echo "$SHA  $crate" | sha256sum -c --quiet || { echo "wasmtime $VERSION: SHA-256 не совпадает с закреплённой" >&2; exit 1; }
    fi
    work=$(mktemp -d "$cache/wasm/build.XXXXXX")
    trap 'rm -rf "$work"' EXIT
    tar -xzf "$crate" -C "$work" --strip-components=1
    cp rust-toolchain.toml "$work/"
    target=$work/target
    serve=run,serve,pulley,component-model,component-model-async
    (cd "$work" && CARGO_PROFILE_RELEASE_STRIP=true CC_x86_64_unknown_linux_musl=$cc cargo build --quiet --locked --release \
        --no-default-features --features "$serve" --target x86_64-unknown-linux-musl --target-dir "$target" --bin wasmtime) >&2
    (cd "$work" && cargo build --quiet --locked --release --no-default-features \
        --features "$serve,compile,cranelift,parallel-compilation" --target-dir "$target" --bin wasmtime) >&2
    cp "$target/release/wasmtime" "$tools/compiler"
    if readelf -lW "$target/x86_64-unknown-linux-musl/release/wasmtime" | grep -q INTERP; then
        echo "wasmtime: файл динамический" >&2
        exit 1
    fi
    cp "$target/x86_64-unknown-linux-musl/release/wasmtime" "$tools/wasmtime"
fi
if [[ -z $component ]]; then
    target=$cache/target-wasm
    (cd userland/wasm && cargo build --quiet --locked --release --target wasm32-wasip2 --target-dir "$target") >&2
    component=$target/wasm32-wasip2/release/wsos_wasm_demo.wasm
fi
pulley=(--target pulley64)
[[ -z ${JIT:-} ]] || pulley=()
out=$tools/$(cat "$component" - <<<"${JIT:-}" | sha256sum | cut -c1-16)
if [[ ! -f $out/app.cwasm ]]; then
    mkdir -p "$out"
    # epoch-interruption: без него предел времени запроса (-W timeout) не работает.
    "$tools/compiler" compile "${pulley[@]}" -W epoch-interruption=y "$component" -o "$out/app.cwasm.tmp" >&2
    mv "$out/app.cwasm.tmp" "$out/app.cwasm"
fi
ln -sf ../wasmtime "$out/wasmtime"
echo "$out"
