# Запуск ядра с HTTP-сервером в QEMU для автотестов. Подключается через `source`.
# После start_server доступны $url, $log и $qemu; QEMU останавливается при выходе.
# qmp КОМАНДА [JSON] — монитор QEMU (tools/qmp.py): отказы снаружи —
# system_reset, quit, stop/cont, set_link.
#   QEMU_WRAP  команда, которая запускает QEMU (tools/vcpu-stop.py run СОКЕТ)
#   HOST_PORT  порт на хосте (по умолчанию 18080, чтобы не мешать ручному запуску);
#              QMP — HOST_PORT+4, заглушки тестов — с HOST_PORT+50

export HOST_PORT=${HOST_PORT:-18080}
# Тесты ждут завершения программы: перезапуск после падения выключен,
# кроме тех, что проверяют его сами (WSOS_RESTART=1).
export WSOS_RESTART=${WSOS_RESTART:-0}
TIMEOUT=${TIMEOUT:-120}
url=http://127.0.0.1:$HOST_PORT

fail() {
    echo "FAIL ${test_name:-$0}: $*, лог: ${log:-ещё нет}"
    exit 1
}
# Команда без `|| fail` под set -e обрывает тест без слов: назвать её.
trap '[[ $- != *e* ]] || echo "FAIL ${test_name:-$0}: обрыв, ${BASH_SOURCE[0]}:$LINENO: $BASH_COMMAND" >&2' ERR

# Сайт выбирается по имени Host: curl ведёт любое имя на эту машину, порт тот же.
names_here() {
    mkdir -p "$PWD/out/curl"
    echo 'connect-to = "::127.0.0.1:"' >"$PWD/out/curl/.curlrc"
    export CURL_HOME=$PWD/out/curl
}

# own_names МАНИФЕСТ ПРОГРАММА… — ещё одно имя, own-ПРОГРАММА.test, которое ведёт
# к программе мимо файлов: снаружи её порт при описанных сайтах закрыт.
own_names() {
    local manifest=$1 program
    shift
    for program; do
        printf '\n[server.own-%s]\nserver_name = ["own-%s.test"]\nproxy_pass = "%s"\n' "$program" "$program" "$program" >>"$manifest"
    done
}

# not_from_program ПРОГРАММА ПУТЬ… — файлы сайта отдаёт входная точка, а сама
# программа — нет (имена — own_names, порт 80 — на HOST_PORT+2).
not_from_program() {
    local program=$1 path code
    shift
    for path; do
        code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 120 "http://own-$program.test:$((HOST_PORT + 2))$path")
        [[ $code == 404 ]] || fail "$path: программа $program отдала файл сама: $code"
    done
}

# start_server <имя теста> [готовый образ]
start_server() {
    test_name=$1
    local img=${2:-out/test-$test_name.img}
    log=out/test-$test_name.log
    # Не соберётся образ — обработчик выхода теста позовёт `kill $qemu` и
    # `wait $qemu`: на слове они отвечают ошибкой, а с пустым значением `wait`
    # ждал бы все фоновые процессы. Раньше нельзя: по незаданному qemu тесты
    # узнают первый запуск.
    qemu=${qemu:-none}
    # Тесты под NAT QEMU читают /metrics по HTTP: тестовая сборка и при
    # PROFILE=release, если тест не задал иное.
    if [[ -z ${2:-} ]]; then
        WSOS_TEST_ROUTES=${WSOS_TEST_ROUTES:-1} WSOS_TRUST_GATEWAY=${WSOS_TRUST_GATEWAY:-1} \
            OUT=$img tools/build.sh >/dev/null || fail "сборка образа не удалась"
    fi
    # cpu_reset: при сбросе (тройная ошибка, -no-reboot) QEMU пишет регистры
    # процессора — так видно, где ядро упало, если оно не успело ничего сказать.
    rm -f "$log.reset"
    [[ -n ${NETDEV:-} ]] || (source tools/env.sh && free_port "$HOST_PORT" $((HOST_PORT + 1))) || fail "порты заняты"
    # Лог прошлой загрузки очищается до запуска: фоновый процесс сделает это
    # позже, и цикл ниже нашёл бы в прежнем логе строку о готовности.
    : >"$log"
    QMP_PORT=$((HOST_PORT + 4)) IMG=$img ${QEMU_WRAP:-} tools/qemu.sh -d cpu_reset -D "$log.reset" </dev/null >"$log" 2>&1 &
    qemu=$!
    # Всё, что тест запустил в фоне (nbd-faults.py и другое), и stop_tpm
    # (tools/swtpm.sh) — иначе после упавшего теста они держали бы порты.
    trap 'sleep 0.5; kill $qemu $(jobs -p) 2>/dev/null || true; ! declare -F stop_tpm >/dev/null || stop_tpm' EXIT

    # Загрузчик UEFI: прошивка сменила карту памяти перед выходом из её служб,
    # и он повторяет выход (не вышло и второй раз — сброс, и ядра не будет).
    local firmware_retry="Error retrieving the memory map for exiting the boot services"
    for ((i = 0; i < TIMEOUT; i++)); do
        grep -q "${WSOS_READY_LOG:-http: listening}" "$log" && return 0
        # Предупреждение о сбое прошлой загрузки (отчёт на томе, этап 16) —
        # не ошибка этой.
        # WSOS_EXPECT_PANIC — ядро и должно упасть: ждём строку WSOS_READY_LOG.
        # WSOS_EXPECT_ERROR — образец строки ERROR, которая в этой загрузке и должна быть.
        [[ -n ${WSOS_EXPECT_PANIC:-} ]] ||
            ! grep -q "ERROR\|EXCEPTION\|panic" <<<"$(grep -v -e "the previous boot ended with a kernel failure" -e "$firmware_retry" "$log" | grep -v -e "${WSOS_EXPECT_ERROR:-^\$}")" || fail "ядро сообщило об ошибке"
        kill -0 $qemu 2>/dev/null || fail "QEMU завершился$([[ -s $log.reset ]] && echo "; регистры при сбросе: $log.reset")$(grep -a '^qemu\|^FAIL' "$log" | tail -n 1 | sed 's/^/: /')"
        sleep 1
    done
    fail "сервер не запустился за $TIMEOUT с"
}

source tools/log.sh

# Ядро выводит лог в порт, не задерживая работу, и последние записи приходят
# позже ответа на команду. Ждёт, пока лог не перестанет расти: перед остановкой
# QEMU, если тест потом ищет в логе запись о только что сделанном.
log_settled() {
    local size=-1 now i quiet=0
    for ((i = 0; i < 90; i++)); do
        now=$(log_state)
        [[ $now == "$size" ]] && quiet=$((quiet + 1)) || quiet=0
        ((quiet < 2)) || return 0
        size=$now
        sleep 1
    done
    fail "лог растёт без остановки"
}

# metric <имя> — значение счётчика из /metrics. На занятом компьютере ядро в
# эмуляции отвечает и позже 5 с, поэтому попыток три. Не ответило — ошибка, и
# со словами: `x=$(metric …)` под set -e обрывает тест молча, а пустой ответ
# сошёл бы в сравнении за ноль. Цикл, который ждёт, пишет `|| true` сам.
metric() {
    local text i
    for i in 1 2 3; do
        if text=$(curl --silent --fail --max-time 5 "$url/metrics"); then
            awk -v name="$1" '$1 == name && $2 ~ /^-?[0-9]+$/ { print $2 }' <<<"$text"
            return
        fi
        sleep 1
    done
    echo "FAIL ${test_name:-}: /metrics не отвечает, счётчик $1" >&2
    return 1
}

# Спящее CPU 0 будит кадр, а не тик таймера: иначе под слабой нагрузкой ядро
# крутилось бы вместо сна. $1 — чем будит (строка лога «… wakes an idle CPU»).
check_wakes() {
    local before woken=0 i
    log_has "$1 wakes an idle CPU" || fail "карта без $1"
    before=$(metric net_irqs)
    # Не каждый раз: кадр мог застать CPU 0 за работой, а на занятом
    # компьютере эмуляция работает почти всё время.
    for ((i = 0; i < 100 && woken < 5; i++)); do
        curl --silent --fail --max-time 5 --output /dev/null "$url/healthz" || fail "запрос $i после паузы"
        sleep 0.05
        ((i % 10 < 9)) || woken=$(($(metric net_irqs) - before))
    done
    ((woken >= 5)) || fail "карта разбудила CPU 0 $woken раз за $i запросов с паузами"
    echo "ok   $test_name: прерываний карты за $i запросов: $woken"
}

# Страницы и потоки программ — без процесса HTTP входной точки: он живёт всегда.
program_pages() { echo $(($(metric user_pages) - $(metric gw_http_pages))); }
# Потоки, созданные программами: главные не в счёт, входная точка своих не создаёт.
program_threads() { metric user_threads; }

# qmp КОМАНДА [JSON-аргументы] — команда монитору QEMU этого теста
qmp() {
    tools/qmp.py "127.0.0.1:$((HOST_PORT + 4))" "$@"
}
