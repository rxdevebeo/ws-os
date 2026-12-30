#!/usr/bin/env bash
# Скачивает сборку Bun под musl и библиотеки Alpine для слоя Linux и сверяет их.
#   Bun: bun-linux-x64-musl.zip с GitHub Releases (версия BUN_VERSION, по
#        умолчанию 1.4.5), сверка с SHASUMS256.txt того же релиза и с
#        закреплённой суммой ниже → ~/.cache/wsos/bun-musl/bun-linux-x64-musl/bun
#   Alpine (ветка ALPINE, main): musl, libgcc, libstdc++ закреплённых версий
#        (этап 7, image.lock). SHA-256 файла пакета сверяется с закреплённой
#        суммой, SHA-1 управляющей части — с индексом APKINDEX, SHA-256 данных —
#        с datahash в пакете → ~/.cache/wsos/dl-musl/root/{lib,usr/lib}
#
# Обновление версий — отдельный коммит: новые версии и суммы здесь, затем
# tools/lock.sh (image.lock), трасса и тесты. Если закреплённой версии в
# репозитории Alpine больше нет (вышло исправление), скрипт останавливается и
# называет новую версию.
# Скачанное — недоверенные данные: каждое в свой новый каталог, разбор —
# python3 -I со скриптом вне этих каталогов (tools/apk.py).
set -euo pipefail
cd "$(dirname "$0")/.."
tools=$PWD/tools
source tools/alpine.sh
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
BUN_VERSION=${BUN_VERSION:-1.4.5}
# Закреплённые версии и суммы (tools/lock.sh собирает их в image.lock).
BUN_SHA256_1_4_5=9b6bdba1fa0914b6adfe48e4438212e2c106d9199b77ba642a9b8a3968a49a59
ALPINE=${ALPINE:-v3.24}
ALPINE_PACKAGES=(
    "musl 1.2.6-r5 68a66da8e260dfc2b9e9e79ca7dc27a86761f2ef37ce528691e4f703fd8b004a"
    "libgcc 15.2.0-r5 393dcd32629f06d7d85409c272d142d0c082772d10b87ef55ee82f47de3be637"
    "libstdc++ 15.2.0-r5 14c987b556f5385a5db18376e788c75f37d85321b8dc1920d926ea7daac1d6f6"
)
[[ ${1:-} == --print-pins ]] && {
    echo "bun $BUN_VERSION $BUN_SHA256_1_4_5"
    for p in "${ALPINE_PACKAGES[@]}"; do echo "alpine-$ALPINE $p"; done
    exit 0
}
# Рядом, а кэш подменяется в конце: оборвавшаяся закачка его не портит.
mkdir -p "$cache"
dl=$(mktemp -d "$cache/dl-musl.XXXXXX")
trap 'rm -rf "$dl"' EXIT
mkdir -p "$dl/bun" "$dl/alpine/idx" "$dl/root"

base=https://github.com/oven-sh/bun/releases/download/bun-v$BUN_VERSION
curl --proto '=https' --tlsv1.2 -sSfL -o "$dl/bun/bun-linux-x64-musl.zip" "$base/bun-linux-x64-musl.zip"
curl --proto '=https' --tlsv1.2 -sSfL -o "$dl/bun/SHASUMS256.txt" "$base/SHASUMS256.txt"
(cd "$dl/bun" && grep " bun-linux-x64-musl.zip$" SHASUMS256.txt | sha256sum -c --quiet)
pin_var=BUN_SHA256_${BUN_VERSION//./_}
if [[ -n ${!pin_var:-} ]]; then
    echo "${!pin_var}  $dl/bun/bun-linux-x64-musl.zip" | sha256sum -c --quiet ||
        { echo "bun $BUN_VERSION: сумма не совпадает с закреплённой" >&2; exit 1; }
elif [[ ${WSOS_BUN_UNPINNED:-0} == 1 ]]; then
    echo "bun $BUN_VERSION: закреплённой суммы нет (проверен только SHASUMS256.txt релиза)" >&2
else
    # Сумма из того же релиза защищает только от порчи, не от подмены
    # (аудит 2026-12-17, P2-M5): без закрепления — только явно.
    echo "bun $BUN_VERSION: закреплённой суммы нет; добавьте BUN_SHA256_${BUN_VERSION//./_} в $0 или задайте WSOS_BUN_UNPINNED=1" >&2
    exit 1
fi
echo "bun $BUN_VERSION musl: SHA-256 совпадает"

repo=https://dl-cdn.alpinelinux.org/alpine/$ALPINE/main/x86_64
curl --proto '=https' --tlsv1.2 -sSfL -o "$dl/alpine/APKINDEX.tar.gz" "$repo/APKINDEX.tar.gz"
tar -xzf "$dl/alpine/APKINDEX.tar.gz" -C "$dl/alpine/idx" 2>/dev/null || true
apks=()
for pin in "${ALPINE_PACKAGES[@]}"; do
    read -r p v sum <<<"$pin"
    current=$(awk -v p="$p" '/^P:/ { name = substr($0, 3) } /^V:/ { if (name == p) { print substr($0, 3); exit } }' "$dl/alpine/idx/APKINDEX")
    [[ $current == "$v" ]] ||
        { echo "Alpine $ALPINE: $p $v больше нет в репозитории (там ${current:-ничего}); обновите версию и сумму в $0 и image.lock" >&2; exit 1; }
    curl --proto '=https' --tlsv1.2 -sSfL -o "$dl/alpine/$p-$v.apk" "$repo/$p-$v.apk"
    echo "$sum  $dl/alpine/$p-$v.apk" | sha256sum -c --quiet ||
        { echo "$p-$v.apk: SHA-256 не совпадает с закреплённой" >&2; exit 1; }
    apks+=("$dl/alpine/$p-$v.apk")
done
python3 -I "$tools/apk.py" verify "$dl/alpine/idx/APKINDEX" "${apks[@]}"
python3 -I "$tools/apk.py" extract "$dl/root" "${apks[@]}"
echo "Alpine $(cat "$dl/alpine/idx/DESCRIPTION"): пакеты сверены и распакованы"

out=$cache/bun-musl
python3 -I -m zipfile -e "$dl/bun/bun-linux-x64-musl.zip" "$dl/bun"
chmod +x "$dl/bun/bun-linux-x64-musl/bun"
mkdir -p "$out"
rm -rf "$out/bun-linux-x64-musl"
mv "$dl/bun/bun-linux-x64-musl" "$out/"
# Последним: по этим архивам tools/cache-check.sh судит обо всём кэше.
cache_replace "$dl" "$cache/dl-musl"
echo "bun: $out/bun-linux-x64-musl/bun"
