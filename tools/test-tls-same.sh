#!/usr/bin/env bash
# Сборка wsos-tls, wsos-acme и wsos-out не зависит от папки: две копии исходников
# в разных местах и с разным CARGO_HOME дают одинаковые байты. Иначе выпуск из
# CI отличался бы файлом wsos-out от собранного на компьютере, и ключ только для
# кода (release/code.pub) получал бы отказ (docs/DEPLOY.md).
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail() { echo "FAIL tls-same: $1"; exit 1; }

meta=$(cargo metadata -q --offline --locked --format-version 1 --filter-platform x86_64-unknown-linux-gnu \
    --manifest-path userland/tls-rs/Cargo.toml) || { echo "skip tls-same: зависимости tls-rs не в кэше cargo"; exit 0; }
crates=$(python3 -I -c '
import json, os, sys
for p in json.load(sys.stdin)["packages"]:
    if p["source"] is None:
        print(os.path.relpath(os.path.dirname(p["manifest_path"]), sys.argv[1]))' "$PWD" <<<"$meta")
home=$(realpath "${CARGO_HOME:-$HOME/.cargo}")
for copy in one two/deeper; do
    mkdir -p "$work/$copy/src"
    # shellcheck disable=SC2086 # имена крейтов без пробелов
    tar -c --exclude=target --exclude=fuzz Cargo.toml rust-toolchain.toml tools/tls-rs.sh tools/rustc-same.sh $crates |
        tar -x -C "$work/$copy/src"
    ln -s "$home" "$work/$copy/cargo"
    CARGO_HOME=$work/$copy/cargo WSOS_TLS_TARGET_DIR=$work/$copy/target TLS_RS_ONLINE=0 \
        bash "$work/$copy/src/tools/tls-rs.sh" >"$work/$copy/bin" || fail "сборка в $copy"
done
for name in wsos-tls wsos-acme wsos-out; do
    one=$(dirname "$(<"$work/one/bin")")/$name
    two=$(dirname "$(<"$work/two/deeper/bin")")/$name
    cmp "$one" "$two" || fail "$name зависит от папки сборки"
    ! grep -aqF "$work" "$one" || fail "$name называет папку сборки"
done
echo "ok   tls-same: wsos-tls, wsos-acme и wsos-out не зависят от папки сборки"
