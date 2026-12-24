#!/usr/bin/env bash
# FrankenPHP на WS-OS в QEMU, профиль frankenphp (manifests/frankenphp.toml), два ядра, серверы под печатью:
#   - самопроверка PHP (userland/php/check.php; в этой сборке нет FTS5);
#   - WordPress на SQLite обычным режимом: установка, вход, REST, картинка;
#   - WordPress в режиме worker: те же проверки, страницы как обычным
#     режимом, запросы не видят друг друга (tools/frankenphp/worker.py);
#   - PHP из загрузок WordPress не выполняется в обоих режимах;
#   - Laravel с Octane в режиме worker: записи, сессия, приложение в памяти;
#   - max_execution_time обрывает бесконечный цикл в обоих режимах, серверы
#     отвечают дальше; 100 страниц в 8 соединений;
#   - сброс машины: данные на месте;
#   - ни одной тревоги о застрявшем цикле событий (его ведут все потоки Go).
# Вызовов вне профиля быть не должно. Нужны tools/fetch-frankenphp.sh и
# tools/fetch-php.sh; без них тест пропускается.
set -euo pipefail
cd "$(dirname "$0")/.."
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
built=${WSOS_TARGET_DIR:-$cache/target}
[[ -x $cache/dl-frankenphp/frankenphp-gnu && -d $cache/dl-php/root ]] ||
    { echo "skip frankenphp: нет FrankenPHP (tools/fetch-frankenphp.sh, tools/fetch-php.sh)"; exit 0; }
wordpress=$(tools/frankenphp/wordpress.sh "$built/frankenphp-site/wordpress")
laravel=$(tools/frankenphp/laravel.sh "$built/frankenphp-site/laravel")
echo '<?php while (true) { $x = ($x ?? 0) + 1; }' >"$wordpress/spin.php"
cp tools/frankenphp/probe.php "$wordpress/wp-content/mu-plugins/"
cp tools/php/plant.php "$wordpress/"
rootfs=$(PHP_APP="$wordpress $laravel" tools/frankenphp-rootfs.sh)
source tools/qemu-server.sh
mkdir -p out
manifest=out/test-frankenphp.toml
sed "s#{APP_KEY}#base64:$(head -c 32 /dev/urandom | base64)#" manifests/frankenphp.toml >"$manifest"
# Предел времени здесь — по часам: без KVM страница, особенно на отладочном
# ядре или занятом компьютере, идёт дольше 20 с. Сроки ответа шлюза и проверки
# health там же сработали бы не по существу.
limit=20
if [[ ${WSOS_QEMU_ACCEL:-auto} == tcg || ! -w /dev/kvm ]]; then
    limit=120
    export WSOS_GATEWAY_RESPONSE_TIMEOUT_MS=300000
    sed -i "/^health = /d; s/MAX_TIME=20\"/MAX_TIME=$limit\"/; 1i gateway_deadline_ms = 0" "$manifest"
fi
own_names "$manifest" web pages laravel
data=out/test-frankenphp-data.img
rm -f "$data"
truncate -s 512M "$data"
export ROOTFS=$rootfs MANIFEST=$manifest MEMORY=${MEMORY:-4G} SMP=${SMP:-2} CPU=max TIMEOUT=1200 APP_PORT=80 DATA_DISK=$data WSOS_RESTART=1
names_here
app=http://web.test:$((HOST_PORT + 2))
second=http://laravel.test:$((HOST_PORT + 2))
third=http://pages.test:$((HOST_PORT + 2))
said() { tr -d '\r' <"$log" | grep -a "$1" | tail -"${2:-6}"; }
clean_log() {
    ! tr -d '\r' <"$log" | grep -a "outside profile\|not in the profile\|unsupported syscall\|EXCEPTION\|panic\|killed by\|Fatal error" |
        grep -v "Maximum execution time" | head -5 | grep . || fail "в логе: вызов вне профиля, падение программы или ошибка"
    [[ $(metric user_syscall_denied) == 0 ]] || fail "user_syscall_denied = $(metric user_syscall_denied)"
    # Опрос сети Go ведут разные потоки: цикл событий ничей, и ядро не
    # должно считать сервер застрявшим (и перезапускать его через 5 минут).
    log_lacks "event loop busy" || fail "ложная тревога: $(said 'event loop busy' 2)"
}
wait_http() { # АДРЕС ПРОГРАММА
    for ((i = 0; i < 900; i++)); do
        curl -sf -o /dev/null --max-time 10 "$1" && return 0
        ! grep -aq "outside profile" "$log" || break
        sleep 1
    done
    fail "$2 не отвечает: $(said "$2" 8)"
}
boot() {
    start_server frankenphp "$@"
    wait_http "$app/healthz" web
    wait_http "$second/up" laravel
    wait_http "$third/healthz" pages
}
boot
for ((i = 0; i < 600; i++)); do grep -aq "check.php: " "$log" && break; sleep 1; done
failed=$(tr -d '\r' <"$log" | grep -a "check\[[0-9]*\]: FAIL " || true)
[[ $(grep -c . <<<"$failed") == 1 && $failed == *"no such module: fts5"* ]] || fail "check.php: $failed $(said 'check' 6)"
echo "ok   check.php: $(said 'check.php: ' 1 | sed 's/.*check.php: //') (нет FTS5)"
python3 -I tools/php/site.py "$app" || fail "WordPress: $(said 'web' 8)"
python3 -I tools/php/site.py "$third" || fail "WordPress worker: $(said 'pages' 8)"
for at in "$app" "$third"; do python3 -I tools/php/uploads.py "$at" --include || fail "PHP из загрузок: $(said 'web' 4) $(said 'pages' 4)"; done
[[ $(curl -s --max-time 60 "$third/healthz") == ok ]] || fail "WordPress worker: /healthz попал в WordPress"
python3 -I tools/frankenphp/worker.py "$third" || fail "WordPress worker: $(said 'pages' 8)"
python3 -I tools/frankenphp/site.py "$second" || fail "Laravel: $(said 'laravel' 8)"

for file in "$app/wp-includes/css/buttons.css" "$third/license.txt" "$second/robots.txt"; do
    curl -sf -o /dev/null --max-time 60 "$file" || fail "$file не отдаётся"
done
not_from_program web /wp-includes/css/buttons.css /license.txt
not_from_program pages /wp-includes/css/buttons.css /license.txt
not_from_program laravel /robots.txt
echo "ok   файлы сайтов отдаёт входная точка, FrankenPHP — нет"

start=$(date +%s)
curl -s -o /dev/null -w '%{http_code}' --max-time $((limit * 2 + 60)) "$app/spin.php" >out/test-frankenphp-spin &
spin=$!
code=$(curl -s -o /dev/null -w '%{http_code}' --max-time $((limit * 2 + 60)) "$second/spin" || true)
wait "$spin" || true
took=$(($(date +%s) - start))
[[ $code == 500 && $(cat out/test-frankenphp-spin) == 500 ]] || fail "бесконечный цикл: worker $code, обычный $(cat out/test-frankenphp-spin) за $took с"
((took >= limit - 1 && took < limit * 3 / 2)) || fail "бесконечный цикл оборван за $took с, предел $limit"
# Строки приходят в лог через последовательный порт, позже ответов.
for ((i = 0; i < 30; i++)); do (($(grep -ac "Maximum execution time of $limit seconds exceeded" "$log") >= 2)) && break; sleep 1; done
(($(grep -ac "Maximum execution time of $limit seconds exceeded" "$log") >= 2)) || fail "нет двух строк max_execution_time: $(said 'Maximum' 4)"
[[ $(curl -s --max-time 60 "$second/sleep?ms=300") == slept ]] || fail "Laravel после обрыва"
echo "ok   max_execution_time=$limit: цикл оборван в обоих режимах за $took с, серверы отвечают"

start=$(date +%s%N)
seq 100 | xargs -P 8 -I{} curl -s -o /dev/null -w '%{http_code}\n' --max-time 300 "$app/?x={}" | sort | uniq -c >out/test-frankenphp-load
[[ $(awk '$2 == 200 { print $1 }' out/test-frankenphp-load) == 100 ]] || fail "100 страниц: $(cat out/test-frankenphp-load)"
echo "ok   WordPress: 100 страниц в 8 соединений за $((($(date +%s%N) - start) / 1000000)) мс, 4 потока"
for name in web laravel pages; do
    log_has "$name\[[0-9]*\]: listening: sealed" || fail "$name не запечатан: $(said "$name" 4)"
done
clean_log
echo "ok   серверы под печатью, вызовов вне профиля нет, тихих ENOSYS $(metric user_syscall_quiet); память программ $(($(metric user_pages) / 256)) МиБ"
kill -9 "$qemu"
wait "$qemu" 2>/dev/null || true
cp "$log" "$log.boot1"
boot out/test-frankenphp.img
python3 -I tools/php/site.py "$app" again || fail "WordPress после сброса: $(said 'web' 8)"
python3 -I tools/php/site.py "$third" again || fail "WordPress worker после сброса: $(said 'pages' 8)"
python3 -I tools/frankenphp/site.py "$second" 10 || fail "Laravel после сброса: $(said 'laravel' 8)"
clean_log
echo "ok   сброс машины: WordPress и Laravel на месте"
qmp quit || true
wait "$qemu" 2>/dev/null || true
