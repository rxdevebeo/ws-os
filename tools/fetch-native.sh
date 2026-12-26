#!/usr/bin/env bash
# Всё для профиля native → ~/.cache/wsos/dl-native:
#   bin/musl-gcc   компилятор C под musl (пакеты Ubuntu musl*, нужен gcc) —
#                  для крейтов с кодом на C, например SQLite в rusqlite
#   root/          Vaultwarden (Alpine) с библиотеками; musl, libgcc, OpenSSL и
#                  zlib — из tools/fetch-musl.sh и tools/fetch-node.sh
# Цель Rust x86_64-unknown-linux-musl ставит rustup (тулчейн — rust-toolchain.toml).
# SHA-256 каждого файла закреплён; обновление версий — отдельный коммит с
# новой трассой (tools/native-trace.sh).
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/alpine.sh
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
dl=$cache/dl-native
UBUNTU=https://archive.ubuntu.com/ubuntu/pool/universe/m/musl
DEBS=(
    "musl_1.2.4-2_amd64.deb 9f0883c20b4b746e05e947bafd99cb933f5494ffaaa6fcd360cbe1fbcf264883"
    "musl-dev_1.2.4-2_amd64.deb 4b451ecb6a0f8469883058cf22a807f3bd9cc16d115cc08b7efc35fe8eb44db2"
)
ALPINE=v3.24
COMMUNITY=(
    "vaultwarden 1.37.5-r0 27dd025369cd3f8db88ba2e026f8c7663b04b8576c2644aa45ed928f44b4b4ea"
    "mimalloc2 2.2.7-r0 78ead288ec6c0056ea973da9b74faa86b77c3d3dd62e93e1ac44e120249eb960"
)
MAIN=(
    "libpq 18.7-r0 b91369ece17e3863a7a737b2e6e9b21c94853bcc2fe38cde2a4e9a0253da9ad7"
    "mariadb-connector-c 3.4.6-r0 8fedab344a8c08622185592b09355dcef634fc681d3b3f8378e4adacbdc1333c"
)
[[ ${1:-} == --print-pins ]] && {
    for p in "${COMMUNITY[@]}" "${MAIN[@]}"; do echo "alpine-$ALPINE $p"; done
    exit 0
}
rm -rf "$dl"
mkdir -p "$dl/deb" "$dl/bin"
for d in "${DEBS[@]}"; do
    read -r file sum <<<"$d"
    alpine_get "$dl/deb/$file" "$UBUNTU/$file"
    echo "$sum  $dl/deb/$file" | sha256sum -c --quiet || { echo "$file: SHA-256 не совпадает с закреплённой" >&2; exit 1; }
    dpkg-deb -x "$dl/deb/$file" "$dl/musl"
done
# Пути в specs — на распакованный каталог: в систему ничего не ставится.
specs=$dl/musl/usr/lib/x86_64-linux-musl/musl-gcc.specs
sed -i "s#/usr/\(lib\|include\)/x86_64-linux-musl#$dl/musl/usr/\1/x86_64-linux-musl#g" "$specs"
printf '#!/bin/sh\nexec gcc "$@" -specs "%s"\n' "$specs" >"$dl/bin/musl-gcc"
chmod 755 "$dl/bin/musl-gcc"
alpine_fetch "$dl" community "${COMMUNITY[@]}"
alpine_fetch "$dl" main "${MAIN[@]}"
grep -qx x86_64-unknown-linux-musl <<<"$(rustup target list --installed)" ||
    echo "нет цели Rust: rustup target add x86_64-unknown-linux-musl" >&2
echo "native: $dl"
