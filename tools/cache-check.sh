#!/usr/bin/env bash
# Скачано ли в кэш то, что закреплено сейчас. Среды выполнения сверяются с
# суммами один раз, при скачивании: после обновления версий образ собирался бы
# из прежнего кэша, а image.lock и аудит называли бы новые.
#
#   tools/cache-check.sh СКРИПТ КАТАЛОГ [СУММА…]
#
# Каждая сумма SHA-256 из СКРИПТА (tools/fetch-*.sh) должна найтись у файла
# в КАТАЛОГЕ, где он хранит скачанное; перечисленные СУММЫ не нужны. Код 1 —
# чего-то нет, и сообщение говорит, что запустить. Распакованное не сверяется:
# скрипты подменяют кэш целиком и только после проверки архивов.
set -euo pipefail
script=$1 dir=$2
shift 2
pins=$(grep -v '^ *#' "$script" | grep -oE '\b[0-9a-f]{64}\b' | sort -u)
for skip in "$@"; do pins=$(grep -vx -- "$skip" <<<"$pins" || true); done
have=$(find "$dir" -type f \( -name '*.apk' -o -name '*.zip' -o -name '*.deb' -o -name '*.tar.xz' -o -name '*-gnu' \) \
    -exec sha256sum {} + 2>/dev/null | cut -d' ' -f1 | sort -u || true)
missing=$(comm -23 <(echo "$pins") <(echo "$have") | grep -c . || true)
[[ $missing == 0 ]] || {
    echo "$dir: в кэше не те версии, что закреплены (не хватает архивов: $missing): запустите $script" >&2
    exit 1
}
