#!/usr/bin/env bash
# Программа не копит кучу ядра (userland/c/kernel-heap.c): подписки
# завершившихся потоков, блоки символических ссылок одной фиксации, удалённые
# файлы под отображениями и длинные имена в /db. На машине с 256 МиБ памяти куча ядра — до 32 МиБ.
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

# Восемь программ заняли всю кучу, что им можно (с портом: остальным — только
# половина). Самому первому ответу машины буфер отправки даёт запас ядра:
# готовых ещё нет, и раньше соединение молчало.
programs=8
: >"$work/hold.toml"
echo 'volume = true' >>"$work/hold.toml"
for ((n = 1; n <= programs; n++)); do
    cat >>"$work/hold.toml" <<TOML

[program.hold$n]
command = ["/bin/kernel-heap", "hold"]
profile = "unrestricted"
db = true
kernel_heap_kib = 8192
port = $((4000 + n))
TOML
done
truncate -s 0 "$work/data.img" "$work/db.img"
truncate -s 256M "$work/data.img" "$work/db.img"
MANIFEST=$work/hold.toml start_server kernel-heap-hold
# По строке ядра, а не программы: её собственной строке куча тоже нужна.
full='the kernel heap of this machine is used up: the program holds'
held() { tr -d '\r' <"$log" | grep "user: hold.*$full" | sed 's/.*user: \(hold[0-9]*\).*/\1/' | sort -u | wc -l; }
for ((i = 0; i < 300 && $(held) < programs; i++)); do sleep 1; done
(($(held) == programs)) || fail "кучу заняли не все программы: $(held) из $programs"
for ((i = 1; i <= 3; i++)); do
    curl --silent --fail --max-time 10 "$url/healthz" >/dev/null || fail "куча занята программами: /healthz, запрос $i"
done
log_lacks_now 'panicked\|EXCEPTION' || fail "ядро: $(grep -a -m1 'panicked\|EXCEPTION' "$log")"
holds=$(tr -d '\r' <"$log" | sed -n "s/.*user: hold.*$full \([0-9]*\) of.*/\1/p" | paste -sd' ')
echo "ok   kernel-heap: программы держат, КиБ: $holds; занято $(($(metric heap_used) >> 10)) из $(($(metric heap_size) >> 10)) КиБ, /healthz отвечает"
kill -9 "$qemu"
wait "$qemu" 2>/dev/null || true
rm -rf -- "$work"
