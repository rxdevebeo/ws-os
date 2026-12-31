#!/usr/bin/env bash
# Программа не копит кучу ядра (userland/c/kernel-heap.c): подписки
# завершившихся потоков, блоки символических ссылок одной фиксации, удалённые
# файлы под отображениями и длинные имена в /db. Имена общей памяти SQLite
# (-shm) у нескольких программ занимают кучу до отказа: программа получает
# ENOMEM, а ядро работает. На машине с 256 МиБ памяти куча ядра — до 32 МиБ.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/qemu-server.sh
mkdir -p out
work=$(mktemp -d out/test-kernel-heap.XXXXXX)
root=$work/root
mkdir -p "$root/bin"
gcc -Wall -Wextra -Werror -O2 -static -pthread userland/c/kernel-heap.c -o "$root/bin/kernel-heap"
truncate -s 256M "$work/data.img"
truncate -s 256M "$work/db.img"
cat >"$work/manifest.toml" <<'TOML'
volume = true

[program.kernel-heap]
command = ["/bin/kernel-heap"]
profile = "unrestricted"
db = true
restart = false
TOML
export PROFILE=${PROFILE:-release} ROOTFS=$root MANIFEST=$work/manifest.toml MEMORY=256M SMP=${SMP:-2}
export DISK= RELEASE_DISK= DATA_DISK=$work/data.img FILES_DISK=$work/db.img TIMEOUT=${TIMEOUT:-1200}
start_server kernel-heap
before=$(metric heap_used)
said() { tr -d '\r' <"$log" | sed -n 's/.*kernel-heap\[[0-9]*\]: //p'; }
for ((i = 0; i < 1200; i++)); do
    ! said | grep "^FAIL" || fail "программа"
    log_lacks_now 'panicked\|EXCEPTION' || fail "ядро: $(grep -a -m1 'panicked\|EXCEPTION' "$log")"
    if said | grep -q "^waiters" && [[ -z ${waited:-} ]]; then
        waited=$(metric heap_used)
        # Без уборки списков — 3000 × 1000 подписок по 16 байт, 48 МиБ.
        ((waited < before + (6 << 20))) || fail "после коротких потоков куча ядра $((waited >> 10)) КиБ, было $((before >> 10))"
    fi
    ! said | grep -q "^done" || break
    log_lacks_now 'kernel-heap\[[0-9]*\]: exited' || fail "программа завершилась: $(tail -3 "$log")"
    sleep 0.5
done
((i < 1200)) || fail "программа не дошла до конца: $(said | tail -1)"
curl --silent --fail --max-time 10 "$url/healthz" >/dev/null || fail "/healthz"
echo "ok   kernel-heap: $(said | grep "^waiters\|^links\|^mapped\|^names" | paste -sd';'); куча ядра $((before >> 10)) → $((waited >> 10)) КиБ, пик $(($(metric heap_peak) >> 10)) КиБ"
kill -9 "$qemu"
wait "$qemu" 2>/dev/null || true

programs=8
{
    echo 'volume = true'
    for ((i = 0; i < programs; i++)); do
        printf '\n[program.shm%d]\ncommand = ["/bin/kernel-heap", "shm"]\nprofile = "unrestricted"\nmemory_mib = 16\ndb = true\nrestart = false\n' "$i"
    done
} >"$work/shm.toml"
truncate -s 0 "$work/data.img" "$work/db.img"
truncate -s 256M "$work/data.img" "$work/db.img"
export MANIFEST=$work/shm.toml
start_server kernel-heap-shm
# Первый ответ — до того, как куча кончится: его буфер отправки остаётся в
# запасе. Первый запрос уже при полной куче остаётся без ответа — это не проверяется.
curl --silent --fail --max-time 10 "$url/healthz" >/dev/null || fail "/healthz до имён -shm"
told() { tr -d '\r' <"$log" | sed -n 's/.*shm[0-9]*\[[0-9]*\]: //p'; }
for ((i = 0; i < 600; i++)); do
    ! told | grep "^FAIL" || fail "имена -shm"
    log_lacks_now 'panicked\|EXCEPTION' || fail "ядро: $(grep -a -m1 'panicked\|EXCEPTION' "$log")"
    (($(told | grep -c "^shm:") < programs)) || break
    sleep 0.5
done
((i < 600)) || fail "имена -shm: ответили не все программы: $(told | paste -sd';')"
told | grep -q "^shm: .*refused" || fail "куча ядра не кончилась, проверять нечего: $(told | paste -sd';')"
curl --silent --fail --max-time 10 "$url/healthz" >/dev/null || fail "/healthz, когда имена -shm заняли кучу"
echo "ok   kernel-heap: имена -shm упёрлись в кучу ядра, ENOMEM: $(told | grep "^shm:" | paste -sd';'), пик $(($(metric heap_peak) >> 10)) КиБ"
kill -9 "$qemu"
wait "$qemu" 2>/dev/null || true
rm -rf -- "$work"
