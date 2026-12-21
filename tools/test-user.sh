#!/usr/bin/env bash
# Этап 1 слоя Linux в QEMU: программы пользователя (userland/) в кольце 3.
#   hello — write, getpid, arch_prctl (TLS), exit_group с кодом 7, argv;
#   fault — чтение по адресу 0: ядро завершает процесс и продолжает работать;
#   spin  — бесконечный цикл без системных вызовов: вытеснение по таймеру,
#           сервер отвечает на /healthz;
#   vm    — этап 2: brk, mmap (резерв 8 ГиБ), страницы по обращению, mprotect,
#           munmap, MADV_DONTNEED, код в странице RWX; после выхода все
#           страницы программы освобождены (user_pages = 0);
#   rofault — запись в страницу только для чтения завершает программу;
#   threads — этап 3: clone, futex-мьютекс и join, TLS и XMM у каждого
#           потока свои, sched_yield, nanosleep, clock_gettime;
#   files — этап 4: программа запускается из архива rootfs в ramdisk
#           (ROOTFS, WSOS_INIT) и читает файлы, каталоги, ссылки, /proc;
#   chello — этап 5: динамическая программа на C (userland/c/chello.c,
#           системный gcc) с glibc этой системы: интерпретатор ld-linux,
#           libc.so.6, printf, malloc, pthread, stdio, часы.
# --kpti — то же с раздельными таблицами страниц, VERW и IBRS: эмулятор изображает
# процессор, которому они не нужны, и сам ядро их не включит.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ ${1:-} == --kpti ]] && export WSOS_SPECULATION=kpti,verw,ibrs
source tools/env.sh
cargo build -q -p wsos-userland --target x86_64-unknown-none --release --target-dir "$WSOS_TARGET_DIR"
bin=$WSOS_TARGET_DIR/x86_64-unknown-none/release
source tools/qemu-server.sh

# start_user <программа> — сервер с этой программой как init.
start_user() {
    export FEATURES=user-init WSOS_USER_INIT=$bin/$1 WSOS_USER_INIT_NAME=$1
    start_server "user-$1"
}
# wait_log <шаблон> <секунды>
wait_log() {
    for ((i = 0; i < $2; i++)); do
        grep -q "$1" "$log" && return 0
        sleep 1
    done
    return 1
}

start_user hello
wait_log "hello\[.*\]: exited with code -*[0-9]" 60 || fail "hello не завершилась: $(grep -a 'user' "$log" | tail -3)"
for line in "hello from user mode" "argc=1 argv0=hello pid=" "tls ok" "exited with code 7"; do
    grep -q "hello\[[0-9]*\]: .*$line" "$log" || fail "hello: нет строки «$line»"
done
curl --silent --fail --max-time 5 "$url/healthz" >/dev/null || fail "/healthz после hello"
kill $qemu; wait $qemu 2>/dev/null || true

start_user fault
wait_log "fault\[.*\]: exited with code -*[0-9]" 60 || fail "fault не завершилась"
# Отчёт о падении как в Linux: адрес, ip, sp, код ошибки и файл со смещением.
grep -q "fault\[[0-9]*\]: killed: exception 14: segfault at 0x0 ip 0x[0-9a-f]* sp 0x[0-9a-f]* error 0x4 in [^ ]*fault+0x[0-9a-f]*," "$log" ||
    fail "fault: нет отчёта о page fault по адресу 0: $(grep -a 'fault\[' "$log" | tail -2)"
curl --silent --fail --max-time 5 "$url/healthz" >/dev/null || fail "/healthz после fault"
[[ $(metric user_faults) == 1 ]] || fail "user_faults=$(metric user_faults)"
kill $qemu; wait $qemu 2>/dev/null || true

start_user vm
wait_log "vm\[.*\]: exited with code -*[0-9]" 120 || fail "vm не завершилась: $(grep -a 'vm\[' "$log" | tail -3)"
grep -q "vm\[[0-9]*\]: FAIL" "$log" && fail "vm: $(grep -a 'vm\[[0-9]*\]: FAIL' "$log")"
grep -q "vm\[[0-9]*\]: exited with code 0" "$log" || fail "vm: $(grep -a 'vm\[' "$log" | tail -2)"
vm_checks=$(grep -c "vm\[[0-9]*\]: ok " "$log")
[[ $(program_pages) == 0 ]] || fail "после выхода vm user_pages=$(program_pages)"
vm_faults=$(metric user_page_faults)
frames_free=$(metric frames_free)
((frames_free > 8000)) || fail "frames_free=$frames_free: память vm не вернулась в список свободных"
kill $qemu; wait $qemu 2>/dev/null || true

start_user threads
wait_log "threads\[.*\]: exited with code -*[0-9]" 240 || fail "threads не завершилась: $(grep -a 'threads\[' "$log" | tail -3)"
grep -q "threads\[[0-9]*\]: FAIL" "$log" && fail "threads: $(grep -a 'threads\[[0-9]*\]: FAIL' "$log")"
grep -q "threads\[[0-9]*\]: exited with code 0" "$log" || fail "threads: $(grep -a 'threads\[' "$log" | tail -2)"
thread_checks=$(grep -c "threads\[[0-9]*\]: ok " "$log")
[[ $(program_threads) == 0 && $(program_pages) == 0 ]] ||
    fail "после threads user_threads=$(program_threads) user_pages=$(program_pages)"
fpu=$(grep -a -o "FPU state: .* bytes" "$log" | head -1)
kill $qemu; wait $qemu 2>/dev/null || true

# То же с XSAVE и AVX (-cpu max): путь, который нужен Bun.
CPU=max start_user threads
wait_log "threads\[.*\]: exited with code -*[0-9]" 240 || fail "threads (-cpu max) не завершилась"
grep -q "threads\[[0-9]*\]: exited with code 0" "$log" ||
    fail "threads (-cpu max): $(grep -a 'threads\[[0-9]*\]: FAIL' "$log" | head -2)"
fpu_max=$(grep -a -o "FPU state: XSAVE, XCR0 0x[0-9a-f]*" "$log" | head -1)
[[ -n $fpu_max ]] || fail "-cpu max: нет XSAVE ($(grep -a 'FPU state' "$log"))"
kill $qemu; wait $qemu 2>/dev/null || true
unset CPU

start_user rofault
wait_log "rofault\[.*\]: exited with code -*[0-9]" 60 || fail "rofault не завершилась"
grep -q "rofault\[[0-9]*\]: killed: exception 14: segfault at .* error 0x7 " "$log" ||
    fail "rofault: $(grep -a 'rofault\[' "$log" | tail -2)"
kill $qemu; wait $qemu 2>/dev/null || true

# Этап 4: программа и файлы — в архиве rootfs ramdisk-контейнера.
# Вне общей папки VirtualBox (out/): она не разрешает символьные ссылки.
rootfs=${XDG_CACHE_HOME:-$HOME/.cache}/wsos/rootfs-test
rm -rf "$rootfs"
mkdir -p "$rootfs/bin" "$rootfs/etc/sub"
cp "$bin/files" "$rootfs/bin/files"
printf 'Hello from the WS-OS rootfs!\n' >"$rootfs/etc/motd"
ln -s motd "$rootfs/etc/link"
printf 'A\n' >"$rootfs/etc/sub/a.txt"
(
    unset FEATURES WSOS_USER_INIT WSOS_USER_INIT_NAME
    export ROOTFS=$rootfs WSOS_INIT=/bin/files
    start_server user-files
    wait_log "files\[.*\]: exited with code -*[0-9]" 120 || fail "files не завершилась: $(grep -a 'files\[\|fs:\|bundle' "$log" | tail -3)"
    grep -q "files\[[0-9]*\]: FAIL" "$log" && fail "files: $(grep -a 'files\[[0-9]*\]: FAIL' "$log")"
    grep -q "files\[[0-9]*\]: exited with code 0" "$log" || fail "files: $(grep -a 'files\[' "$log" | tail -2)"
    grep -q "files\[[0-9]*\]: writev works" "$log" || fail "files: нет вывода writev"
    curl --silent --fail --max-time 5 "$url/healthz" >/dev/null || fail "/healthz после files"
    grep -c "files\[[0-9]*\]: ok " "$log" >out/test-user-files.count
    kill $qemu; wait $qemu 2>/dev/null || true
)
file_checks=$(cat out/test-user-files.count)

# Этап 5: динамическая программа с glibc этой Linux-системы (ничего не скачивается).
grootfs=${XDG_CACHE_HOME:-$HOME/.cache}/wsos/rootfs-glibc
rm -rf "$grootfs"
mkdir -p "$grootfs/bin" "$grootfs/lib/x86_64-linux-gnu" "$grootfs/lib64" "$grootfs/etc"
gcc -O2 -pthread -o "$grootfs/bin/chello" userland/c/chello.c
gcc -O2 -pthread -o "$grootfs/bin/signals" userland/c/signals.c
gcc -O2 -pthread -o "$grootfs/bin/pairs" userland/c/pairs.c
cp -L /lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 /lib/x86_64-linux-gnu/libc.so.6 "$grootfs/lib/x86_64-linux-gnu/"
ln -s /lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 "$grootfs/lib64/ld-linux-x86-64.so.2"
printf 'Hello from the WS-OS rootfs!\n' >"$grootfs/etc/motd"
(
    unset FEATURES WSOS_USER_INIT WSOS_USER_INIT_NAME
    export ROOTFS=$grootfs WSOS_INIT=/bin/chello
    start_server user-chello
    wait_log "chello\[.*\]: exited with code -*[0-9]" 120 || fail "chello не завершилась: $(grep -a 'chello\[\|interpreter' "$log" | tail -3)"
    for line in "hello from glibc: argc=1 argv0=/bin/chello" "malloc 10 MiB: ok" "threads joined: ok" \
        "motd: Hello from the WS-OS rootfs!" "realtime: ok" "harmonic(1000) = 7.485471" "exited with code 3"; do
        grep -qF "$line" "$log" || fail "chello: нет «$line»"
    done
    grep -q "unsupported syscall" "$log" && fail "chello: $(grep -a 'unsupported syscall' "$log" | head -3)"
    [[ $(program_pages) == 0 ]] || fail "после chello user_pages=$(program_pages)"
    kill $qemu; wait $qemu 2>/dev/null || true
)

# Сигналы (glibc): обработчики, маски, SIGSEGV, sigaltstack, FPU, EINTR,
# приостановка потока как у JavaScriptCore, завершение по SIGTERM (код 143).
(
    unset FEATURES WSOS_USER_INIT WSOS_USER_INIT_NAME
    export ROOTFS=$grootfs WSOS_INIT=/bin/signals
    start_server user-signals
    wait_log "signals\[.*\]: exited with code -*[0-9]" 120 || fail "signals не завершилась: $(grep -a 'signals\[' "$log" | tail -3)"
    grep -q "signals\[[0-9]*\]: FAIL" "$log" && fail "signals: $(grep -a 'signals\[[0-9]*\]: FAIL' "$log" | head -3)"
    grep -q "signals done (0 failures)" "$log" || fail "signals: $(grep -a 'signals\[' "$log" | tail -3)"
    grep -q "signals\[[0-9]*\]: killed by signal 15" "$log" || fail "signals: SIGTERM не завершил процесс"
    grep -q "signals\[[0-9]*\]: exited with code 143" "$log" || fail "signals: $(grep -a 'signals\[.*exited' "$log")"
    grep -q "unsupported syscall" "$log" && fail "signals: $(grep -a 'unsupported syscall' "$log" | head -3)"
    grep -c "signals\[[0-9]*\]: ok " "$log" >out/test-user-signals.count
    kill $qemu; wait $qemu 2>/dev/null || true
)
signal_checks=$(cat out/test-user-signals.count)

# Пары и каналы (этап 12): socketpair(AF_UNIX) и pipe2 — asyncio, uvloop, Redis.
(
    unset FEATURES WSOS_USER_INIT WSOS_USER_INIT_NAME
    export ROOTFS=$grootfs WSOS_INIT=/bin/pairs
    start_server user-pairs
    wait_log "pairs\[.*\]: exited with code -*[0-9]" 120 || fail "pairs не завершилась: $(grep -a 'pairs\[' "$log" | tail -3)"
    grep -q "pairs\[[0-9]*\]: FAIL" "$log" && fail "pairs: $(grep -a 'pairs\[[0-9]*\]: FAIL' "$log" | head -5)"
    grep -q "pairs done (0 failures)" "$log" || fail "pairs: $(grep -a 'pairs\[' "$log" | tail -3)"
    grep -q "unsupported syscall" "$log" && fail "pairs: $(grep -a 'unsupported syscall' "$log" | head -3)"
    grep -c "pairs\[[0-9]*\]: ok " "$log" >out/test-user-pairs.count
    kill $qemu; wait $qemu 2>/dev/null || true
)
pair_checks=$(cat out/test-user-pairs.count)

start_user spin
wait_log "spin\[.*\]: spin start" 60 || fail "spin не запустилась"
# QEMU без KVM с программой, занимающей процессор на 100%, может надолго
# остановить саму Linux-ВМ, где идут тесты: тогда curl «ждёт» десятки секунд при
# --max-time 5 (замечено: 11, 24 и 87 с); curl не может превысить свой
# тайм-аут, если ему дают процессор. Такой запрос повторяется и учитывается
# отдельно; отказ ядра — быстрая ошибка или тайм-аут около 5 с — провал.
max_ms=0
host_stalls=0
for ((i = 0; i < 20; i++)); do
    start_ns=$(date +%s%N)
    if t=$(curl --silent --fail --max-time 5 --output /dev/null --write-out '%{time_total}' "$url/healthz"); then
        ms=$(awk -v t="$t" 'BEGIN { printf "%d", t * 1000 }')
        ((ms > max_ms)) && max_ms=$ms
    else
        wall_ms=$(( ($(date +%s%N) - start_ns) / 1000000 ))
        if ((wall_ms > 7000 && host_stalls < 3)); then
            host_stalls=$((host_stalls + 1))
            continue
        fi
        fail "/healthz не ответил, пока spin крутится (запрос $i, $wall_ms мс)"
    fi
    sleep 0.2
done
preempt=$(metric user_preemptions)
# На одном ядре spin вытесняется тиками CPU 0. На нескольких она на другом
# ядре и возвращается на CPU 0 не чаще раза в 100 мс (`smp::AP_SLICE_MAX_US`),
# если ядро никому не нужно; под эмуляцией QEMU счёт плавает (5–52 за прогон),
# поэтому здесь — только что возвраты есть (таймер того ядра работает).
if ((${SMP:-1} > 1)); then min_preempt=0; else min_preempt=100; fi
((preempt > min_preempt)) || fail "user_preemptions=$preempt (нужно больше $min_preempt)"
if grep -q "EXCEPTION\|panic" "$log"; then fail "ошибка в логе ядра"; fi
echo "ok   user: hello (write, getpid, TLS, exit 7), fault (процесс завершён, ядро живо)," \
    "vm ($vm_checks проверок, страниц по обращению $vm_faults, после выхода user_pages=0, свободных кадров $frames_free)," \
    "rofault (запись в страницу только для чтения — завершение)," \
    "threads ($thread_checks проверок; $fpu; с -cpu max — ${fpu_max#FPU state: })," \
    "files ($file_checks проверок, из архива rootfs), signals ($signal_checks проверок, SIGTERM — код 143)," \
    "pairs ($pair_checks проверок: socketpair, pipe2, statfs)," \
    "chello (glibc: ld-linux, printf, malloc, pthread, stdio)," \
    "spin (вытеснений $preempt, /healthz до $max_ms мс$( ((host_stalls)) && echo ", остановок хоста: $host_stalls"))"
