#!/usr/bin/env bash
# php-ext.sh ФАЙЛ.so [zts] — собирает userland/php/wsos_code.c компилятором gcc
# этой машины: под PHP образа (заголовки Alpine, tools/fetch-php.sh) или, с
# zts, под FrankenPHP (tools/fetch-frankenphp.sh). С libc не связывается: её
# функции даёт сам процесс PHP. Нет заголовков — код 3.
set -euo pipefail
out=$(realpath -m "$1")
cd "$(dirname "$0")/.."
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
if [[ ${2:-} == zts ]]; then
    php=$cache/dl-frankenphp/include libc=()
    [[ -f $php/main/php.h ]] || { echo "нет заголовков PHP (tools/fetch-frankenphp.sh)" >&2; exit 3; }
else
    dev=$cache/dl-php/dev/root/usr/include
    php=$dev/php84 libc=(-nostdinc -isystem "$dev" -isystem "$(gcc -print-file-name=include)")
    [[ -f $php/main/php.h && -f $dev/stdio.h ]] || { echo "нет заголовков PHP (tools/fetch-php.sh)" >&2; exit 3; }
fi
gcc -std=gnu11 -O2 -Wall -Wextra -Werror -Wno-unused-parameter -fPIC -fvisibility=hidden -fno-stack-protector \
    -U_FORTIFY_SOURCE -ffile-prefix-map="$PWD/=" "${libc[@]}" \
    -isystem "$php" -isystem "$php/main" -isystem "$php/Zend" -isystem "$php/TSRM" \
    -DCOMPILE_DL_WSOS_CODE -shared -nostdlib -Wl,-z,relro,-z,now,--build-id=none -s userland/php/wsos_code.c -o "$out"
