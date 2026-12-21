#!/usr/bin/env bash
# Кладёт базу часовых поясов в rootfs: ROOTFS/usr/share/zoneinfo.
#
#   tools/zoneinfo.sh ROOTFS
#
# Нужна libc (localtime, strftime при TZ), zoneinfo Python, Go и ключу
# timezone манифеста (ядро проверяет, что пояс есть в rootfs). Источник —
# база этой Linux-системы (пакет tzdata), без right/ и posix/ (копии с
# високосными секундами и дубликаты) — около 2 МБ. /etc/localtime не
# кладётся: без TZ процесс живёт в UTC.
#   ZONEINFO  каталог базы, по умолчанию /usr/share/zoneinfo
set -euo pipefail
rootfs=${1:?ROOTFS}
src=${ZONEINFO:-/usr/share/zoneinfo}
[[ -f $src/UTC && -f $src/Europe/Moscow ]] || { echo "нет базы часовых поясов в $src (пакет tzdata)" >&2; exit 3; }
mkdir -p "$rootfs/usr/share/zoneinfo"
tar -C "$src" -chf - --exclude=./right --exclude=./posix --exclude='*.tab' --exclude=./SECURITY . |
    tar -C "$rootfs/usr/share/zoneinfo" -xf -
