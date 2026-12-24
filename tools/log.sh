# Подключается из тестов: ожидание строк лога QEMU (переменная log).

# log_has ОБРАЗЕЦ [СЕКУНД] — ждёт строку о том, что уже произошло: она приходит
# позже ответа программы или команды.
log_has() {
    local i
    for ((i = 0; i < ${2:-20}; i++)); do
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
    for ((i = 0; i < 20; i++)); do
        ! grep -aq -- "$1" "$log" || return 1
        [[ -z ${qemu:-} ]] || kill -0 "$qemu" 2>/dev/null || return 0
        now=$(log_lines)
        [[ $now != "$size" ]] || return 0
        size=$now
        sleep 1
    done
}
