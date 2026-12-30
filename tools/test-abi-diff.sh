#!/usr/bin/env bash
# Случайные последовательности системных вызовов (userland/c/abi-diff.c):
# epoll и poll, mmap, блокировки файлов, сигналы, таймеры, файлы. Программа
# выполняет их на этом Linux, затем в WS-OS и сверяет каждый ответ.
#   SEED=N    зерно (по умолчанию 1), COUNT=N  последовательностей на раздел (40)
#   SECTION=  один раздел: epoll mmap locks signals clocks timers files
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/qemu-server.sh
SEED=${SEED:-1} COUNT=${COUNT:-40} SECTION=${SECTION:-all}
mkdir -p out
work=$(mktemp -d out/test-abi-diff.XXXXXX)
trap 'chmod -R u+rwx "$work"; rm -rf -- "$work"' EXIT
root=$work/root
mkdir -p "$root/bin" "$root/lib/x86_64-linux-gnu" "$root/lib64"
gcc -Wall -Wextra -Werror -Wno-unused-result -Wno-format-truncation -O2 -fPIE -pie \
    userland/c/abi-diff.c -o "$root/bin/abi-diff"
"$root/bin/abi-diff" "$work/linux" "$SEED" "$COUNT" "$SECTION" >"$root/sample"
# Второй прогон на Linux: расхождение здесь — ошибка программы, а не WS-OS.
"$root/bin/abi-diff" "$work/again" "$SEED" "$COUNT" "$SECTION" "$root/sample" >"$work/linux.log"
! grep -q "^DIFF" "$work/linux.log" || { cat "$work/linux.log"; echo "FAIL abi-diff: на Linux ответы не повторяются"; exit 1; }
cp -L /lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 /lib/x86_64-linux-gnu/libc.so.6 "$root/lib/x86_64-linux-gnu/"
ln -s /lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 "$root/lib64/ld-linux-x86-64.so.2"
cat >"$work/manifest.toml" <<EOF
[program.abi-diff]
command = ["/bin/abi-diff", "/tmp/abi", "$SEED", "$COUNT", "$SECTION", "/sample"]
profile = "unrestricted"
restart = false
EOF
(
    export ROOTFS=$root MANIFEST=$work/manifest.toml
    start_server abi-diff
    for ((i = 0; i < ${TIMEOUT:-300}; ++i)); do
        grep -aq 'abi-diff\[[0-9]*\]: exited\|abi-diff\[[0-9]*\]: killed' "$log" && break
        kill -0 "$qemu" 2>/dev/null || fail "QEMU завершился"
        sleep 1
    done
    tr -d '\r' <"$log" | sed -n 's/.*abi-diff\[[0-9]*\]: //p' >out/test-abi-diff.txt
    grep "^ABIDIFF [a-z]*:" out/test-abi-diff.txt || true
    grep -q "^ABIDIFF done" out/test-abi-diff.txt || fail "программа не дошла до конца: $(tail -5 out/test-abi-diff.txt)"
    if grep -q "^DIFF" out/test-abi-diff.txt; then
        grep "^DIFF\|^     " out/test-abi-diff.txt | head -80
        fail "ответы Linux и WS-OS различаются (SEED=$SEED), всё — out/test-abi-diff.txt"
    fi
    echo "ok   abi-diff: ответы Linux и WS-OS совпали (SEED=$SEED, по $COUNT последовательностей)"
)
