#!/usr/bin/env bash
# Собирает отобранные тесты системных вызовов LTP (Linux Test Project) в одну
# программу для tools/test-ltp.sh. Отбор: новый интерфейс
# (tst_test), вызов есть в ядре, тесту не нужны fork, execve, диски, модули и
# cgroup. Библиотека LTP правится в одном месте: тест идёт в самом процессе,
# а не в потомке (fork в WS-OS нет). Печатает путь к программе; 3 — не собрать.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos/ltp
version=20260930
sum=b9837481134fa6eabce91c2fba57d96695f81360468f83e11e6982584ad4d29d
# Номер — версия правок ниже: другие правки — другой каталог.
src=$cache/build-$version-2
mkdir -p "$cache"
if [[ ! -f $src/lib/libltp.a ]]; then
    file=$cache/ltp-full-$version.tar.xz
    if [[ ! -f $file ]]; then
        curl -fsSL --proto '=https' -o "$file.part" \
            "https://github.com/linux-test-project/ltp/releases/download/$version/ltp-full-$version.tar.xz" ||
            { echo "не удалось скачать LTP" >&2; exit 3; }
        mv -f -- "$file.part" "$file"
    fi
    echo "$sum  $file" | sha256sum -c --quiet - >&2 || { echo "сумма LTP не совпала" >&2; exit 3; }
    mkdir -p "$src"
    tar -xJf "$file" -C "$src" --strip-components=1
    python3 -I - "$src/lib/tst_test.c" <<'PY'
import sys
p = sys.argv[1]
s = open(p).read()
def put(old, new):
    global s
    assert s.count(old) == 1, old
    s = s.replace(old, new)
# Родителя нет: ни сигналов ему, ни проверки «родитель — init».
put("static void heartbeat(void)\n{\n", "static void heartbeat(void)\n{\n\treturn;\n")
put("\tdo_test_cleanup();\n\texit(0);\n}\n\nstatic pid_t test_pid;", "\tdo_test_cleanup();\n}\n\nstatic pid_t test_pid;")
put("\ttest_pid = fork();\n\tif (test_pid < 0)\n", "\ttestrun();\n\talarm(0);\n\treturn;\n\tif (test_pid < 0)\n")
put("\tkill(-test_pid, SIGKILL);\n\talarm(5);\n", "\t_exit(TBROK);\n")
# Потомков не бывает (wait в WS-OS — ENOSYS), следа ошибок ядра — тоже.
put("\t\ttst_reap_children();\n\n\t\tif (results_equal(&saved_results, results))\n\t\t\ttst_brk(TBROK, \"Test haven't", "\t\tif (results_equal(&saved_results, results))\n\t\t\ttst_brk(TBROK, \"Test haven't")
put("\t\ttst_reap_children();\n\n\t\tif (results_equal(&saved_results, results))\n\t\t\ttst_brk(TBROK, \"Test %i", "\t\tif (results_equal(&saved_results, results))\n\t\t\ttst_brk(TBROK, \"Test %i")
put("\ttst_test = self;\n", "\ttst_test = self;\n\ttst_test->taint_check = 0;\n")
open(p, "w").write(s)
PY
    # pkg-config нужен configure только для необязательных библиотек.
    printf '#!/bin/sh\ncase $1 in --version) echo 0.29.0;; --atleast-pkgconfig-version) ;; *) exit 1;; esac\n' >"$cache/no-pkg-config"
    chmod +x "$cache/no-pkg-config"
    (cd "$src" && PKG_CONFIG=$cache/no-pkg-config ./configure && make -s -j"$(nproc)" -C lib) >"$cache/build.log" 2>&1 ||
        { tail -5 "$cache/build.log" >&2; exit 3; }
fi
work=$cache/run-2
mkdir -p "$work/obj"
calls=$src/testcases/kernel/syscalls
skip='forks_child|SAFE_FORK|fork\(\)|needs_device|mount_device|needs_checkpoints|all_filesystems|needs_cmds|SAFE_EXEC|execv|runs_script|needs_cgroup|SAFE_CLONE|needs_drivers|needs_hugetlb|hugepages|needs_kconfigs|ioctl_loop|ioctl_ns|find_clock_gettime_vdso'
: >"$work/list.new"
while read -r dir; do
    for c in "$calls/$dir"/*.c; do
        [[ -f $c ]] && grep -q 'struct tst_test test' "$c" && ! grep -Eq "$skip" "$c" || continue
        name=$(basename "$c" .c)
        id=${name//[^A-Za-z0-9_]/_}
        o=$work/obj/$id.o
        if [[ ! -f $o ]]; then
            # Не собрался (нет библиотеки или заголовка) — в списке его нет.
            gcc -w -O2 -D_GNU_SOURCE -Dmain="ltp_main_$id" -I"$src/include" -I"$src/include/old" \
                -I"$calls/utils" -I"$calls/$dir" -c "$c" -o "$o.tmp" 2>>"$cache/build.log" || continue
            objcopy --keep-global-symbol="ltp_main_$id" "$o.tmp"
            mv "$o.tmp" "$o"
        fi
        echo "T($id, \"$name\")" >>"$work/list.new"
    done
done <"$root/tools/ltp/calls.txt"
sort -u "$work/list.new" >"$work/list.h"
mapfile -t objects < <(sed -E "s/^T\(([^,]*),.*/\1/; s|^|$work/obj/|; s/$/.o/" "$work/list.h")
gcc -w -O2 -I"$work" "$root/tools/ltp/runner.c" "${objects[@]}" "$src/lib/libltp.a" -lpthread -lrt -o "$work/ltp"
echo "$work/ltp"
