#!/usr/bin/env bash
# Этап 11 в QEMU: программы на нескольких ядрах (userland/src/bin/smp.rs).
#   - SMP=4: ядро поднимает остальные ядра (INIT/SIPI), программа видит 4 CPU
#     в sched_getaffinity и /sys/devices/system/cpu/online;
#   - сброс TLB: читатель на другом ядре не видит старую страницу после
#     mmap MAP_FIXED (счётчик ap_evictions растёт);
#   - два счётчика вдвоём идут параллельно: их время процессора на отрезок
#     от общего старта до последнего конца — не меньше 1,4 (по очереди было
#     бы 1); XMM каждого потока цел после переходов между ядрами; futex между
#     ядрами; срок ожидания в 1 мс, поставленный на другом ядре, будит
#     спящее CPU 0 вовремя; короткие сны, poll, eventfd, getrandom,
#     вопросы о сокете, взгляд MSG_PEEK, флаги fcntl и запись в лог не идут через CPU 0;
#   - время ядер: сон, ожидание и работа вместе — всё время, а без нагрузки
#     ядра спят (cpu_total_us, cpu_sleep_us, cpu_spin_us);
#   - SMP=1: всё то же на одном ядре (cpus 1, ap_runs 0);
#   - SMP=4: куча (brk) сжимается, пока другие потоки пишут в stdout
#     (userland/src/bin/heap.rs); порядок замков, вместе с ожиданием чужого
#     ядра, нигде не обратный;
#   - SMP=4 с PCID и раздельными таблицами: переход в ядро и обратно TLB не
#     сбрасывает, и устаревшие записи снимает счётчик изменений таблиц
#     (`speculation::tables_changed`). Только на KVM: эмулятор сбрасывает TLB при
#     каждой записи CR3 и такой ошибки не покажет;
#   - SMP=34: ядро берёт 32 и предупреждает о лишних.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
cargo build -q -p wsos-userland --target x86_64-unknown-none --release --target-dir "$WSOS_TARGET_DIR"
bin=$WSOS_TARGET_DIR/x86_64-unknown-none/release
source tools/qemu-server.sh
export FEATURES=user-init WSOS_USER_INIT=$bin/smp WSOS_USER_INIT_NAME=smp

# Всё время ядер, сон и активное ожидание, мкс — из одного ответа.
cpu_time() {
    curl --silent --fail --max-time 5 "$url/metrics" |
        awk '{ v[$1] = $2 } END { print v["cpu_total_us"], v["cpu_sleep_us"], v["cpu_spin_us"] }'
}

# run <ядер> — запуск, проверки программы; выводит строку итога.
run() {
    export SMP=$1
    start_server "smp-$1"
    for ((i = 0; i < 300; i++)); do
        grep -q "smp\[[0-9]*\]: exited" "$log" && break
        sleep 1
    done
    log_lacks "smp\[[0-9]*\]: FAIL" || fail "$(grep -a 'smp\[[0-9]*\]: FAIL' "$log")"
    log_has "smp\[[0-9]*\]: exited with code 0" || fail "программа не завершилась: $(grep -a 'smp\[' "$log" | tail -3)"
    log_lacks "EXCEPTION\|panic" || fail "ошибка в логе ядра"
    value() { grep -a -o "smp\[[0-9]*\]: $1 [0-9]*" "$log" | awk '{ print $NF }'; }
    cpus=$(value cpus) one=$(value "one us") two=$(value "two us") par=$(value "parallel x100") late=$(value "late us")
    [[ $cpus == "$1" ]] || fail "программа видит $cpus CPU вместо $1"
    curl --silent --fail --max-time 5 "$url/healthz" >/dev/null || fail "/healthz после программы"
    ap_runs=$(metric ap_runs) evictions=$(metric ap_evictions) ap_syscalls=$(metric ap_syscalls) own=$(($(value naps) + 6 * $(value events) + 8 * $(value queries)))
    # Чтений соединения, ушедших на CPU 0: ядро пишет их при выходе программы.
    recv_cpu0=$(grep -a 'smp\[[0-9]*\]: of them on CPU 0' "$log" | grep -o '\b45x[0-9]*' | cut -dx -f2 || true)
    queries=$(value queries)
    local total sleep spin total1 sleep1
    read -r total sleep spin < <(cpu_time)
    # Сон ядра, которое ещё спит, в счётчик не попал, а не наоборот.
    ((sleep + spin <= total)) || fail "сон $sleep и ожидание $spin мкс больше всего времени ядер $total"
    sleep 3
    read -r total1 sleep1 _ < <(cpu_time)
    # Порог низкий: эмулятор считает медленно, и опрос метрик виден.
    idle=$((100 * (sleep1 - sleep) / (total1 - total)))
    ((idle >= 40 && idle <= 100)) || fail "без нагрузки ядра спят $idle % времени"
    kill $qemu; wait $qemu 2>/dev/null || true
}

run 4
((ap_runs > 0)) || fail "ap_runs=0: потоки не уходили на другие ядра"
# Половина ожиданий: отдельное опаздывает и из-за занятого компьютера.
((late < 4000)) || fail "ожидание в 1 мс опаздывает на $late мкс: CPU 0 проспал чужой таймер"
((ap_syscalls >= own * 9 / 10)) || fail "другие ядра выполнили $ap_syscalls вызовов, а коротких вызовов было $own: они идут через CPU 0"
((${recv_cpu0:-0} < queries / 10)) || fail "через CPU 0 прошло $recv_cpu0 чтений соединения из $((2 * queries))"
((evictions > 0)) || fail "ap_evictions=0: читатель не выводился из программы при подмене страницы"
# Степень параллельности, а не «двое против одного»: скорость эмуляции
# (TCG) плавает между запусками и внутри одного, и сравнение времени двух
# прогонов падало и без вины ядра.
((par >= 140)) || fail "два потока: параллельность $((par / 100)).$((par % 100 / 10)) (двое ${two} мкс, один ${one} мкс)"
echo "ok   smp 4: $(grep -a -o 'smp: [0-9]* CPUs.*' "$log" | head -1); TLB: 300 подмен без устаревших записей (выводов из программы $evictions); счётчик: один $((one / 1000)) мс, два $((two / 1000)) мс, параллельность $((par / 100)).$((par % 100 / 10)); заходов на других ядрах $ap_runs; futex между ядрами; срок 1 мс опаздывает на $late мкс; коротких вызовов $own, вызовов на других ядрах $ap_syscalls; без нагрузки ядра спят $idle % времени"

run 1
((ap_runs == 0)) || fail "ap_runs=$ap_runs на одном ядре"
echo "ok   smp 1: те же проверки на одном ядре (один $((one / 1000)) мс, два $((two / 1000)) мс, параллельность $((par / 100)).$((par % 100 / 10)); без нагрузки ядро спит $idle % времени)"

if [[ ${WSOS_QEMU_ACCEL:-auto} != tcg && -w /dev/kvm ]] && grep -qw pcid /proc/cpuinfo; then
    CPU=host WSOS_SPECULATION=kpti run 4
    log_has "separate page tables (PCID)" || fail "PCID не включён: $(grep -a 'speculation:' "$log" | head -1)"
    ((evictions > 0)) || fail "PCID: ap_evictions=0"
    echo "ok   smp 4 с PCID: 300 подмен без устаревших записей (выводов из программы $evictions)"
else
    echo "пропуск: PCID проверяется только на KVM с процессором, где он есть"
fi

WSOS_USER_INIT=$bin/heap WSOS_USER_INIT_NAME=heap SMP=4 start_server smp-heap
for ((i = 0; i < 120; i++)); do
    grep -q "heap\[[0-9]*\]: exited\|KERNEL PANIC" "$log" && break
    sleep 1
done
log_has "heap\[[0-9]*\]: exited with code 0" || fail "куча и запись в stdout: $(grep -a 'heap\[\|lock \|PANIC' "$log" | tail -5)"
evictions=$(metric ap_evictions) inversions=$(metric lock_order_inversions)
((evictions > 100)) || fail "ap_evictions=$evictions: куча сжималась, когда других потоков не было"
((inversions == 0)) || fail "порядок замков обратный: $inversions ($(grep -a 'inversion' "$log" | head -3))"
kill $qemu; wait $qemu 2>/dev/null || true
echo "ok   smp 4: куча сжимается, пока другие потоки пишут в stdout (выводов из программы $evictions)"

# Процессоров больше, чем умеет ядро: о лишних сказано в логе.
export SMP=34
# QEMU 8.2 при 34 процессорах иногда падает сам (3 загрузки из 40), чаще ещё до
# готовности ядра, и start_server завершает тест. Поэтому загрузка — в своей
# оболочке, а её код 139 значит, что упал QEMU.
eval "server_$(declare -f fail)"
boot34() (
    fail() {
        local code=0
        kill -0 $qemu 2>/dev/null || wait $qemu || code=$?
        ((code != 139)) || exit 139
        server_fail "$@"
    }
    start_server smp-34
    log_has "WARNING: 2 CPUs of 34 are not used" || fail "о лишних процессорах не сказано: $(grep -a 'smp: ' "$log" | head -3)"
)
for ((i = 0; i < 4; i++)); do
    code=0
    boot34 || code=$?
    ((code == 139)) || break
    echo "QEMU упал сам (SIGSEGV): ещё раз"
done
((code != 139)) || fail "QEMU упал сам $i раза подряд"
((code == 0)) || exit "$code"
log=out/test-smp-34.log
echo "ok   smp 34: $(grep -a -o 'smp: WARNING.*' "$log" | tr -d '\r')"
