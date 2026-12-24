#!/usr/bin/env bash
# Делит rootfs на слой базы и слой приложения (этап 15, tools/bundle.py --base).
#
#   tools/rootfs-layers.sh ROOTFS [APP_DIR]
#
# База — ROOTFS без /app (рантайм, библиотеки, /bin/wsos-tls): каталог
# ROOTFS.base. Приложение — каталог ROOTFS.app с одним /app: APP_DIR, если
# задан, иначе ROOTFS/app. Печатает две строки: путь базы и путь приложения.
# Файлы — жёсткие ссылки (без копирования; та же ФС, что ROOTFS), архив базы
# у tools/bundle.py воспроизводим: та же база — тот же SHA-256, и на сервер её
# второй раз не заливают.
set -euo pipefail
rootfs=${1:?ROOTFS}
app=${2:-$rootfs/app}
[[ -d $rootfs && -d $app ]] || { echo "нет каталога $rootfs или $app" >&2; exit 2; }
base=$rootfs.base
layer=$rootfs.app
rm -rf "$base" "$layer"
cp -al "$rootfs" "$base"
rm -rf "$base/app"
# Состав базы (tools/components.py) — рядом с каталогом, не внутри.
rm -f "$base.components"
[[ ! -f $rootfs.components ]] || cp "$rootfs.components" "$base.components"
mkdir -p "$layer"
# APP_DIR может быть на другой ФС (рабочая копия): тогда копия, а не ссылки.
cp -al "$app" "$layer/app" 2>/dev/null || { rm -rf "$layer/app"; cp -a "$app" "$layer/app"; }
echo "$base"
echo "$layer"
