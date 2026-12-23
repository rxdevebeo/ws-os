#!/usr/bin/env bash
# Собирает образ контента out/content.img: MBR и один раздел FAT32 со смещением 1 МиБ.
# Содержимое — каталог site/ и сгенерированный файл BIG.BIN для проверки целостности.
#   OUT  путь к образу, по умолчанию out/content.img
set -euo pipefail
cd "$(dirname "$0")/.."

OUT=${OUT:-out/content.img}
BIG=out/gen/BIG.BIN
# Длина не кратна ни кластеру, ни блоку: проверяется чтение хвоста.
BIG_LEN=$((8 * 1024 * 1024 + 123))

# Имена 8.3 в верхнем регистре; LFN WS-OS не читает.
name_re="^[A-Z0-9_~!#$&'(){}@^-]{1,8}(\\.[A-Z0-9_~!#$&'(){}@^-]{1,3})?$"
while IFS= read -r -d '' path; do
    name=$(basename "$path")
    if ! [[ $name =~ $name_re ]]; then
        echo "content: имя не в формате 8.3 (верхний регистр): ${path#site/}" >&2
        exit 1
    fi
done < <(find site -mindepth 1 -print0)

mkdir -p "$(dirname "$BIG")" "$(dirname "$OUT")"
work=$(mktemp -d "${OUT}.build.XXXXXX")
big_work=
cleanup() {
    rm -f -- "$work/content.img"
    rmdir -- "$work"
    if [[ -n $big_work ]]; then
        rm -f -- "$big_work/BIG.BIN"
        rmdir -- "$big_work"
    fi
}
trap cleanup EXIT

if [[ ! -f $BIG || $(stat -c %s "$BIG") != "$BIG_LEN" ]]; then
    # Детерминированные псевдослучайные байты: SHA-256 от номера блока.
    big_work=$(mktemp -d "${BIG}.build.XXXXXX")
    python3 - "$big_work/BIG.BIN" "$BIG_LEN" <<'PY'
import hashlib, sys
path, length = sys.argv[1], int(sys.argv[2])
with open(path, "wb") as f:
    written, i = 0, 0
    while written < length:
        chunk = hashlib.sha256(i.to_bytes(8, "little")).digest()[: length - written]
        f.write(chunk)
        written += len(chunk)
        i += 1
PY
    mv -f -- "$big_work/BIG.BIN" "$BIG"
fi

tmp=$work/content.img
truncate -s 64M "$tmp"
# Это файл, а не диск: без ключа sfdisk в конце сбрасывает кэш всех файловых
# систем машины (sync) и виснет, если одна из них не отвечает.
echo 'start=2048, type=c' | sfdisk --quiet --no-tell-kernel "$tmp"
mkfs.fat -F 32 --offset 2048 -n WS-OS "$tmp" $((63 * 1024)) >/dev/null
export MTOOLS_SKIP_CHECK=1
# Время файлов — время изменения исходников (-m), в UTC: FAT не хранит часовой
# пояс, а сервер отдаёт его как Last-Modified в GMT.
TZ=UTC mcopy -m -s -i "$tmp@@1M" site/* ::
TZ=UTC mcopy -m -i "$tmp@@1M" "$BIG" ::BIG.BIN
mv -f -- "$tmp" "$OUT"
echo "контент: $OUT"
