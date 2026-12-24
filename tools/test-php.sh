#!/usr/bin/env bash
# PHP на WS-OS в QEMU, профиль php (manifests/php.toml):
# самопроверка (userland/php/check.php), WordPress на SQLite под
# `php -S` в двух экземплярах под печатью — установка, вход, REST, картинки;
# PHP из загрузок не выполняется; max_execution_time на бесконечном цикле;
# 100 страниц в 8 соединений (без KVM — 20 в 2); сброс машины. Вызовов вне профиля быть не должно. Нужен
# tools/fetch-php.sh; без него тест пропускается.
set -euo pipefail
cd "$(dirname "$0")/.."
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
built=${WSOS_TARGET_DIR:-$cache/target}
[[ -x $cache/dl-php/root/usr/bin/php84 ]] || { echo "skip php: нет PHP (tools/fetch-php.sh)"; exit 0; }
site=$(tools/php/wordpress.sh "$built/php-site/wordpress")
cat >"$site/spin.php" <<'P'
<?php
// Бесконечный цикл: его обрывает предел времени. Предел из манифеста (20 с
// процессора) под нагрузкой в эмуляции длиннее ожидания входной точки (30 с),
// поэтому здесь свой, 5 с: тот же таймер.
if (isset($_GET['limit'])) { exit(ini_get('max_execution_time')); }
set_time_limit(5);
if (isset($_GET['sleep'])) { sleep(8); exit('slept'); }
while (true) { $x = ($x ?? 0) + 1; }
P
cp tools/php/plant.php "$site/"
echo '<?php session_start(); $_SESSION["n"] = ($_SESSION["n"] ?? 0) + 1; echo $_SESSION["n"], " ", session_save_path();' >"$site/visits.php"
rootfs=$(PHP_APP=$site tools/php-rootfs.sh)
source tools/qemu-server.sh
data=out/test-php-data.img
# Без KVM первая страница WordPress идёт десятки секунд: сроки ответа (504) и
# перезапуск по health там сработали бы не по существу, а на занятом компьютере
# страница не укладывается и в 20 с процессора из манифеста.
limit=20 slow=1 manifest=out/test-php.toml
mkdir -p out
cp manifests/php.toml "$manifest"
if [[ ${WSOS_QEMU_ACCEL:-auto} == tcg || ! -w /dev/kvm ]]; then
    limit=280 slow=8
    export WSOS_GATEWAY_RESPONSE_TIMEOUT_MS=300000
    { echo "gateway_deadline_ms = 0"; sed "/^health = /d; s/max_execution_time=20\"/max_execution_time=$limit\"/" manifests/php.toml; } >"$manifest"
fi
own_names "$manifest" web
export ROOTFS=$rootfs MANIFEST=$manifest MEMORY=3G CPU=max TIMEOUT=900 APP_PORT=80 DATA_DISK=$data WSOS_RESTART=1
names_here
app=http://wordpress.test:$((HOST_PORT + 2))
said() { tr -d '\r' <"$log" | grep -a "$1" | tail -"${2:-4}"; }
clean_log() {
    tr -d '\r' <"$log" | grep -a "outside profile\|not in the profile\|unknown syscall\|EXCEPTION\|panic\|Fatal error" | grep -v "metrics:\|Maximum execution time" | head -5 >out/test-php-denied || true
    [[ ! -s out/test-php-denied ]] || fail "в логе: $(cat out/test-php-denied)"
}
healthy() {
    for ((i = 0; i < 300; i++)); do curl -sf --max-time 5 -o /dev/null "$app/healthz" && return 0; sleep 1; done
    fail "WordPress не отвечает: $(said 'web' 8)"
}
rm -f "$data"
truncate -s 256M "$data"
checked() { # самопроверка занимает процессор: страницы — после неё
    for ((i = 0; i < 300; i++)); do grep -aq "check.php: " "$log" && break; sleep 1; done
}
start_server php
checked
tr -d '\r' <"$log" | grep -a "FAIL " && fail "check.php"
checks=$(tr -d '\r' <"$log" | grep -a "check.php: " | tail -1 | sed 's/.*check.php: //')
[[ $checks == *"ошибок 0"* ]] || fail "check.php: $checks $(said 'check' 6)"
echo "ok   check.php: $checks"
healthy
python3 -I tools/php/site.py "$app" || fail "WordPress: $(said 'web' 8)"
static=(/wp-includes/css/buttons.css /wp-admin/images/wordpress-logo.svg /license.txt)
for path in "${static[@]}"; do curl -sf -o /dev/null --max-time 60 "$app$path" || fail "$path не отдаётся"; done
not_from_program web "${static[@]}"
echo "ok   WordPress: файлы сайта отдаёт входная точка, php -S — нет"
python3 -I tools/php/uploads.py "$app" --include || fail "PHP из загрузок: $(said 'web' 8)"

log_has "wsos: /data/uploads/x.php is outside the release" || fail "отказа выполнить файл из /data нет в логе"

start=$(date +%s%N)
code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 280 "$app/spin.php")
took=$((($(date +%s%N) - start) / 1000000))
[[ $code == 500 ]] || fail "бесконечный цикл: код $code за $took мс"
((took >= 4500 && took < 30000 * slow)) || fail "бесконечный цикл оборван за $took мс"
# Строку PHP пишет до ответа, но в лог на хосте она идёт через
# последовательный порт и приходит позже ответа.
for ((i = 0; i < 30; i++)); do grep -aq "Maximum execution time of 5 seconds exceeded" "$log" && break; sleep 1; done
log_has "Maximum execution time of 5 seconds exceeded" || fail "нет строки max_execution_time"
[[ $(curl -s --max-time $((60 * slow)) "$app/spin.php?sleep=1") == slept ]] || fail "сон 8 с засчитан как время процессора"
got=$(curl -s --max-time $((30 * slow)) "$app/spin.php?limit=1") || true
[[ $got == "$limit" ]] || fail "max_execution_time из манифеста: «$got», ждали $limit"
echo "ok   max_execution_time=$limit, set_time_limit(5): цикл оборван за $took мс, сон 8 с не засчитан, экземпляр жив"

# Сеансы — на томе и общие у экземпляров; после сброса машины — ниже.
visit() { curl -s --max-time $((30 * slow)) -b "$jar" -c "$jar" "$app/visits.php"; }
jar=out/test-php-cookies
rm -f "$jar"
for n in 1 2 3 4; do
    got=$(visit) || true
    [[ $got == "$n /data/php-sessions" ]] || fail "сеанс PHP: «$got», ждали $n"
done
echo "ok   сеанс PHP общий у двух экземпляров, лежит в /data"

# Без KVM страница готовится около 10 с, а экземпляр `php -S` берёт один
# запрос за раз: при 8 соединениях очередь на экземпляр длиннее 30 с, которые
# ждёт входная точка. Поэтому там — по соединению на экземпляр.
pages=100 conns=8
[[ ${WSOS_QEMU_ACCEL:-auto} != tcg && -w /dev/kvm ]] || pages=20 conns=2
start=$(date +%s%N)
seq $pages | xargs -P $conns -I{} curl -s -o /dev/null -w '%{http_code}\n' --max-time $((120 * slow)) "$app/?x={}" | sort | uniq -c >out/test-php-load
[[ $(awk '$2 == 200 { print $1 }' out/test-php-load) == "$pages" ]] || fail "$pages страниц: $(cat out/test-php-load)"
echo "ok   $pages страниц в $conns соединений за $((($(date +%s%N) - start) / 1000000)) мс, два экземпляра"
clean_log
kill -9 "$qemu"
wait "$qemu" 2>/dev/null || true
start_server php out/test-php.img
checked
healthy
python3 -I tools/php/site.py "$app" again || fail "после сброса: $(said 'web' 8)"
got=$(visit) || true
[[ $got == "5 /data/php-sessions" ]] || fail "сеанс PHP после сброса: «$got»"
clean_log
for ((i = 0; i < 120; i++)); do grep -aq "job wp-cron: exited with code" "$log" && break; sleep 1; done
log_has "job wp-cron: exited with code 0" || fail "WP-Cron: $(said 'wp-cron' 4)"
echo "ok   WP-Cron заданием"
echo "ok   сброс машины: сайт на месте, вызовов вне профиля нет; $(curl -s "$url/metrics" | grep -E '^user_syscall_quiet' || true)"
qmp quit || true
wait "$qemu" 2>/dev/null || true
