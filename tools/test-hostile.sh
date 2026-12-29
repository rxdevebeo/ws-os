#!/usr/bin/env bash
# Враждебная программа (userland/src/bin/hostile.rs): сценарии,
# которые раньше останавливали ядро. Ядро должно завершить только программу
# или вернуть ей ошибку, а сервер — продолжать отвечать на /healthz.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
cargo build -q -p wsos-userland --target x86_64-unknown-none --release --target-dir "$WSOS_TARGET_DIR"
bin=$WSOS_TARGET_DIR/x86_64-unknown-none/release
source tools/qemu-server.sh

# run <имя-сценария> <ожидаемая строка лога> — программа hostile под этим именем.
run() {
    export FEATURES=user-init WSOS_USER_INIT=$bin/hostile WSOS_USER_INIT_NAME=$1
    start_server "$1"
    for ((i = 0; i < ${WAIT:-60}; i++)); do
        # Строка о куче — последняя при выходе процесса: после неё лог полон.
        grep -q "$1\[[0-9]*\]: kernel heap" "$log" && break
        log_lacks_now "EXCEPTION\|panicked" || fail "ядро остановлено: $(grep -a -m1 'EXCEPTION\|panicked' "$log")"
        sleep 1
    done
    log_has "$1\[[0-9]*\]: exited" || fail "$1 не завершилась: $(grep -a "$1\[" "$log" | tail -2)"
    log_lacks "$1\[[0-9]*\]: FAIL" || fail "$(grep -a "$1\[[0-9]*\]: FAIL" "$log")"
    log_has "$2" || fail "нет строки «$2»: $(grep -a "$1\[" "$log" | tail -2)"
    sleep "${AFTER:-0}"
    curl --silent --fail --max-time 5 "$url/healthz" >/dev/null || fail "/healthz после $1"
    log_lacks "EXCEPTION\|panicked" || fail "ядро остановлено после $1"
    echo "ok   $1: $(grep -a -o "$2.*" "$log" | head -1)"
    kill $qemu; wait $qemu 2>/dev/null || true
}

run hostile "hostile\[[0-9]*\]: exited with code 0"
run hostile-tf "hostile-tf\[[0-9]*\]: killed: exception 1: "
# QEMU без KVM (TCG) вместо #SS даёт #PF, поэтому допустимы 12, 13 и 14.
run hostile-rsp "hostile-rsp\[[0-9]*\]: killed: exception 1[234]: "
run hostile-sig "hostile-sig\[[0-9]*\]: killed by signal 11"
# Отчёт о падении: исключение, пойманное обработчиком до завершения сигналом.
run hostile-refault "hostile-refault\[[0-9]*\]: killed by signal 11 (SIGSEGV) after exception 14: segfault at 0x8 ip 0x[0-9a-f]* sp 0x[0-9a-f]* error 0x4 in hostile-refault+0x"
# Аудит 9 декабря 2026, А2: кадр rt_sigreturn с неканоническим rsp отвергается.
run hostile-sigret "hostile-sigret\[[0-9]*\]: killed: bad signal frame"
# Находка 12: SMEP, SMAP, UMIP (нужен процессор с ними — -cpu max); sgdt в
# кольце 3 — #GP.
CPU=max run hostile-umip "hostile-umip\[[0-9]*\]: killed: exception 13: "
# Под KVM -cpu max даёт только то, что есть у процессора хоста: без SMAP
# (до Broadwell) ядро обязано сказать об этом, а остальное включить.
want="SMEP SMAP UMIP"
if [[ -r /proc/cpuinfo ]] && grep -q '^flags.* vmx\|^flags.* svm' /proc/cpuinfo && ! grep -q '^flags.* smap' /proc/cpuinfo; then
    want="SMEP UMIP; WARNING: not supported: SMAP"
fi
grep -q "cpu protection: $want" out/test-hostile-umip.log ||
    fail "SMEP/SMAP/UMIP: $(grep -a -o 'cpu protection.*' out/test-hostile-umip.log)"
echo "ok   cpu protection: $want"
# Находка 13, ASLR: два процесса одной программы — стек, mmap и куча у
# каждого свои (исполняемый файл без PIE остаётся по своему адресу).
export FEATURES=user-init WSOS_USER_INIT=$bin/hostile WSOS_USER_INIT_NAME=hostile-aslr,hostile-aslr
start_server hostile-aslr
for ((i = 0; i < 60; i++)); do
    (( $(grep -ac "hostile-aslr\[[0-9]*\]: aslr " "$log") >= 2 )) && break
    sleep 1
done
mapfile -t layouts < <(grep -a -o "aslr stack=.*" "$log" | tr -d '\r')
(( ${#layouts[@]} == 2 )) || fail "ASLR: строк раскладки ${#layouts[@]} вместо 2"
for key in stack mmap brk; do
    a=$(grep -o "$key=[0-9a-f]*" <<<"${layouts[0]}"); b=$(grep -o "$key=[0-9a-f]*" <<<"${layouts[1]}")
    [[ -n $a && $a != "$b" ]] || fail "ASLR: $key одинаков у двух процессов ($a)"
done
curl --silent --fail --max-time 5 "$url/healthz" >/dev/null || fail "/healthz после hostile-aslr"
echo "ok   hostile-aslr: ${layouts[0]} | ${layouts[1]#aslr }"
kill $qemu; wait $qemu 2>/dev/null || true

# Вызовов тысячи, в TCG и профиле dev — около минуты.
WAIT=180 run hostile-limits "hostile-limits\[[0-9]*\]: exited with code 0"
# Куча ядра на процесс не выше его предела (budget.rs, 8 МиБ).
peak=$(grep -a -o "hostile-limits\[[0-9]*\]: kernel heap: .*peak [0-9]*" out/test-hostile-limits.log | grep -o "[0-9]*$")
[[ -n $peak && $peak -le 8192 ]] || fail "hostile-limits: пик кучи ядра на процесс ${peak:-?} КиБ > 8192"
echo "ok   hostile-limits: пик кучи ядра на процесс $peak КиБ"

# Аудит 22 декабря 2026: куча ядра под текстом /proc/self/maps и число шагов
# poll с одним epoll. Раньше первая роняла ядро, вторая — сторож CPU 0.
for smp in 1 2; do
    SMP=$smp WAIT=180 run hostile-maps "hostile-maps\[[0-9]*\]: exited with code 0"
    SMP=$smp WAIT=180 run hostile-epoll "hostile-epoll\[[0-9]*\]: exited with code 0"
done

# Таймеры timer_create: неверные аргументы, предел, случайные вызовы, выход
# потоков и процесса со взведёнными таймерами; на одном ядре и на двух. Сроки
# последних — до 0,5 с после выхода: ядро должно их пережить.
for smp in 1 2; do
    SMP=$smp AFTER=1 WAIT=180 run hostile-timers "hostile-timers\[[0-9]*\]: exited with code 0"
    log_has "hostile-timers\[[0-9]*\]: timers done" || fail "hostile-timers не дошла до конца"
done

# Временные порты машины: программа не держит их без счёта (аудит 28 декабря 2026, P-1).
run hostile-ports "hostile-ports\[[0-9]*\]: exited with code 0"

# Отказ в памяти посреди вызова: ошибка программе, а не потерянное событие или
# наполовину закрытые дескрипторы (аудит 28 декабря 2026, K-3). Случайные отказы —
# после запуска программы: `mremap` должен получить второй и на возврате.
WSOS_ALLOC_FAULTS=20 WSOS_ALLOC_FAULTS_RANDOM=2000 run hostile-nomem "hostile-nomem\[[0-9]*\]: exited with code 0"

# Падение приложения (код 3): ядро перезапускает его с задержкой 1 с, 2 с, 4 с.
export FEATURES=user-init WSOS_USER_INIT=$bin/hostile WSOS_USER_INIT_NAME=hostile-crash WSOS_RESTART=1
start_server hostile-crash
for ((i = 0; i < 60; i++)); do
    grep -q "restarting in 4000 ms" "$log" && break
    sleep 1
done
for d in 1000 2000 4000; do
    log_has "hostile-crash: exited with code 3, restarting in $d ms" || fail "нет перезапуска с задержкой $d мс"
done
curl --silent --fail --max-time 5 "$url/healthz" >/dev/null || fail "/healthz после перезапусков"
echo "ok   hostile-crash: перезапусков $(metric user_restarts), задержки 1, 2, 4 с"
kill $qemu; wait $qemu 2>/dev/null || true
export WSOS_RESTART=0

# Смещение preadv/pwritev у 2^64: EINVAL, ядро остаётся жить.
run hostile-offset "hostile-offset\[[0-9]*\]: exited with code 0"

# DF и AC программы на прерываниях и #PF не доходят до ядра (ошибка ядра в
# trap::enter и перезагрузка, если дошли).
run hostile-flags "hostile-flags\[[0-9]*\]: exited with code 0"

# Паника ядра: сообщение, пауза (до подключения тома — 30 с) и сброс машины. tools/qemu.sh запускает QEMU
# с -no-reboot, поэтому сброс завершает QEMU с кодом 0; без сброса ядро
# остановилось бы навсегда.
test_name=panic log=out/test-panic.log
FEATURES=panic-test OUT=out/test-panic.img tools/build.sh >/dev/null || fail "сборка образа не удалась"
: >"$log" # не принять прошлый лог за нынешний
IMG=out/test-panic.img tools/qemu.sh </dev/null >"$log" 2>&1 &
qemu=$!
for ((i = 0; i < 90; i++)); do
    kill -0 $qemu 2>/dev/null || break
    sleep 1
done
kill -0 $qemu 2>/dev/null && fail "QEMU не перезагрузился за 90 с"
status=0; wait $qemu || status=$?
log_has "panic-test: deliberate kernel panic" || fail "нет сообщения о панике"
log_has "rebooting in" || fail "нет сообщения о перезагрузке"
((status == 0)) || fail "QEMU завершился с кодом $status, а не сбросом машины"
log_has "before the data volume was mounted .*rebooting in 30 s" || fail "паника до тома — не пауза 30 с: $(grep "rebooting" "$log")"
echo "ok   panic: сообщение, пауза 30 с (до тома), сброс машины"

# Сторож CPU 0 (FAILURES Я1): задача исполнителя крутится без уступки —
# машина сбрасывается сама. С включёнными прерываниями замечает таймер CPU 0
# (одно ядро), с выключенными — таймер другого ядра (SMP=2).
for mode in watchdog-test watchdog-test-irqoff; do
    test_name=$mode log=out/test-$mode.log smp=1 expect="CPU 0 executor stuck for"
    [[ $mode == watchdog-test-irqoff ]] && smp=2 expect="seen from another CPU"
    FEATURES=$mode OUT=out/test-$mode.img tools/build.sh >/dev/null || fail "сборка образа не удалась"
    : >"$log" # не принять прошлый лог за нынешний
    SMP=$smp IMG=out/test-$mode.img tools/qemu.sh </dev/null >"$log" 2>&1 &
    qemu=$!
    for ((i = 0; i < 90; i++)); do
        kill -0 $qemu 2>/dev/null || break
        sleep 1
    done
    kill -0 $qemu 2>/dev/null && fail "QEMU не сброшен сторожем за 90 с"
    status=0; wait $qemu || status=$?
    log_has "watchdog-test: executor task spins forever" || fail "задача-зависание не запущена"
    log_has "$expect" || fail "нет сообщения сторожа «$expect»: $(tail -3 "$log")"
    ((status == 0)) || fail "QEMU завершился с кодом $status, а не сбросом машины"
    echo "ok   $mode: $(grep -a -o "$expect.*" "$log" | head -1)"
done
