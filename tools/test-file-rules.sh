#!/usr/bin/env bash
# Правила имён, каталогов, каналов и epoll (userland/c/file-rules.c) в /tmp,
# /data, /files и /db: какой файл находит имя после переноса каталога, что
# остаётся после отказа, кому достаются байты канала. Та же программа сначала
# проходит на Linux.
#   tools/test-file-rules.sh
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/qemu-server.sh
mkdir -p out
work=$(mktemp -d out/test-file-rules.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/root/bin" "$work/linux"
gcc -Wall -Wextra -Werror -static -O2 -pthread userland/c/file-rules.c -o "$work/root/bin/file-rules"
"$work/root/bin/file-rules" "$PWD/$work/linux" >"$work/linux.log" ||
    { cat "$work/linux.log"; echo "FAIL программа не проходит на Linux" >&2; exit 1; }
truncate -s 256M "$work/data.img"
truncate -s 256M "$work/files.img"
truncate -s 256M "$work/db.img"
cat >"$work/manifest.toml" <<'TOML'
volume = true

[program.rules]
command = ["/bin/file-rules", "/tmp", "/data", "/files", "/db"]
profile = "unrestricted"
restart = false
threads = 4
files = true
db = true
TOML
(
    export ROOTFS=$work/root MANIFEST=$work/manifest.toml SMP=${SMP:-4} TIMEOUT=${TIMEOUT:-400} MEMORY=${MEMORY:-1G} \
        DATA_DISK=$work/data.img FILES_DISK=$work/files.img DB_DISK=$work/db.img
    start_server file-rules
    for ((i = 0; i < 300; ++i)); do
        grep -aq 'rules\[[0-9]*\]: exited\|rules\[[0-9]*\]: killed\|panicked at' "$log" && break
        kill -0 "$qemu" 2>/dev/null || fail "QEMU завершился"
        sleep 1
    done
    tr -d '\r' <"$log" | sed -n 's/.*rules\[[0-9]*\]: //p'
    log_lacks 'panicked at' || fail "ядро упало: $(grep -a -m1 'panicked at' "$log")"
    log_has 'rules\[[0-9]*\]: exited with code 0' || fail "правила нарушены"
    echo 'ok   имена, каталоги, каналы и epoll — по правилам Linux'
)
