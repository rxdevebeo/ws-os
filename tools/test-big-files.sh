#!/usr/bin/env bash
# Большие файлы в памяти (userland/c/big-files.c, kernel/src/fs.rs — Pages::trim,
# fs::buried): усечение, удаление и замена файла в сотни МиБ идут порциями.
# Соседний поток той же программы не ждёт дольше WORST_MS; содержимое после
# усечения и роста — нули; место удалённого возвращается: за проход пишется
# вдвое больше предела. Предел — на один файл: пока удаление не на диске, файл
# ещё числится за программой, и запись нового ждёт фиксации, а не отказывает.
# После всего — кадров файлов не остаётся: усечение, посреди которого файл
# отображают и фиксируют, ничего не теряет.
#   ANY_WAIT=1 — не проверять ожидание (сравнение ядер)
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/qemu-server.sh
mkdir -p out
work=$(mktemp -d out/test-big-files.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
root=$work/root
mkdir -p "$root/bin" "$work/linux"
gcc -Wall -Wextra -Werror -O2 -static -pthread userland/c/big-files.c -o "$root/bin/big-files"
"$root/bin/big-files" "$PWD/$work/linux" 16 2 >"$work/linux.log" ||
    { cat "$work/linux.log"; echo "FAIL программа не проходит на Linux" >&2; exit 1; }
truncate -s 3G "$work/data.img"
cat >"$work/manifest.toml" <<TOML
volume = true

[program.big-files]
command = ["/bin/big-files", "/data", "${MIB:-256}", "2"]
profile = "unrestricted"
data_mib = 300
restart = false
TOML
(
    export ROOTFS=$root MANIFEST=$work/manifest.toml MEMORY=3G SMP=${SMP:-1} TIMEOUT=${TIMEOUT:-900}
    export PROFILE=${PROFILE:-release} DISK= RELEASE_DISK= DATA_DISK=$work/data.img
    start_server big-files
    say() { tr -d '\r' <"$log" | sed -n 's/.*big-files\[[0-9]*\]: \(.* waited \|FAIL \|done\)/\1/p'; }
    for ((i = 0; i < 800; ++i)); do
        grep -aq 'big-files\[[0-9]*\]: exited\|panicked at' "$log" && break
        kill -0 "$qemu" 2>/dev/null || fail "QEMU завершился"
        sleep 1
    done
    say
    log_lacks 'panicked at\|EXCEPTION' || fail "ядро упало: $(grep -a -m1 'panicked at\|EXCEPTION' "$log")"
    log_has 'big-files\[[0-9]*\]: exited with code 0' || fail "программа не прошла"
    # Удалённое возвращается порциями и после выхода программы. Без утечек
    # занято 56 КиБ (замер), потерянный лист с его страницами — ещё 36.
    for ((i = 0; i < 20; ++i)); do
        left=$(metric tmpfs_bytes)
        ((${left:-999999999} <= 81920)) && break
        sleep 1
    done
    ((left <= 81920)) || fail "файлов нет, а занято $left байт"
    echo "ok   $(tr -d '\r' <"$log" | grep -ao 'race: .*'), осталось $left байт"
    if [[ -z ${ANY_WAIT:-} ]]; then
        worst=$(say | sed -n 's/.*waited up to \([0-9]*\) ms.*/\1/p' | sort -n | tail -1)
        [[ -n $worst ]] || fail "в логе нет замеров ожидания"
        ((worst <= ${WORST_MS:-60})) || fail "соседний поток ждал $worst мс"
    fi
    echo "ok   большие файлы: усечение и удаление порциями, содержимое верное"
)
