# Подключается из тестов: ожидание строк лога QEMU (переменная log).

# log_has ОБРАЗЕЦ [СЕКУНД] — ждёт строку о том, что уже произошло: она приходит
# позже ответа программы или команды. Без KVM порт отстаёт от событий на
# десятки секунд: под нагрузкой ядро выводит в него сотни байт в секунду.
log_has() {
    local i
    for ((i = 0; i < ${2:-90}; i++)); do
        grep -aq -- "$1" "$log" && return 0
        sleep 1
    done
    return 1
}

# log_last ОБРАЗЕЦ — последняя целая строка лога, с образца до конца: конец
# лога может застать строку на полуслове, и от числа останется часть.
log_last() {
    grep -ao -- "$1"$'\r' "$log" | tail -1 | tr -d '\r'
}

# Строк в логе без тех, что занятая машина пишет сама каждую секунду: о
# медленных кругах и счётчиках.
log_lines() { grep -avc 'net: slow poll\|executor: slow iteration\|metrics: ' "$log" || true; }

# log_lacks ОБРАЗЕЦ — строки нет и в затихшем логе: сразу после действия она
# могла ещё не выйти, и проверка прошла бы зря. Остановленная машина уже вывела всё.
log_lacks() {
    local size=-1 now i
    for ((i = 0; i < 90; i++)); do
        ! grep -aq -- "$1" "$log" || return 1
        [[ -z ${qemu:-} ]] || kill -0 "$qemu" 2>/dev/null || return 0
        now=$(log_lines)
        [[ $now != "$size" ]] || return 0
        size=$now
        sleep 1
    done
}

# no_panic ЛОГ... — в логах нет сбоя ядра; найденное печатается. `-a`: из-за
# байта не из UTF-8 grep без него назвал бы лог двоичным, а строку не показал.
# Конвейер с `grep -q` не годится: под pipefail найденное читалось бы как отказ.
no_panic() {
    local bad
    cat -- "$@" >/dev/null || return 1
    bad=$(cat -- "$@" | grep -av "the previous boot ended with a kernel failure" | grep -a "EXCEPTION\|panicked" | head -n 5 || true)
    [[ -z $bad ]] || { printf '%s\n' "$bad" >&2; return 1; }
}
