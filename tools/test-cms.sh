#!/usr/bin/env bash
# Готовые системы на PHP с общей MariaDB в QEMU (manifests/cms.toml): Drupal и BookStack ставятся заданиями при первом старте, под
# печатью в двух экземплярах; вход, запись, загрузка файлов, закрытые пути,
# cron заданием; сброс машины во время установки и после наполнения.
# Вызовов вне профиля быть не должно. Нужен tools/fetch-php.sh; без него тест
# пропускается.
#   DRUPAL_STORE=sqlite  Drupal на SQLite в своей /data, а не на MariaDB
#   CUTS=N               сбросов во время установки (по умолчанию 2)
set -euo pipefail
cd "$(dirname "$0")/.."
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
[[ -x $cache/dl-php/root/usr/bin/php84 ]] || { echo "skip cms: нет PHP (tools/fetch-php.sh)"; exit 0; }
# Без KVM с ядром dev установка дольше 600 с, которые есть у задания.
[[ ${WSOS_QEMU_ACCEL:-auto} != tcg && -w /dev/kvm ]] || export PROFILE=${PROFILE:-release}
source tools/qemu-server.sh
names_here
drupal=http://drupal.test:$((HOST_PORT + 2))
bookstack=http://bookstack.test:$((HOST_PORT + 2))
mkdir -p out
manifest=out/cms.toml
sed "s|APP_URL=http://bookstack.test|APP_URL=$bookstack|" manifests/cms.toml >"$manifest"
[[ ${DRUPAL_STORE:-mariadb} != sqlite ]] || sed -i 's|"DRUPAL_DB_HOST=127.0.0.1", ||' "$manifest"
if [[ ${WSOS_QEMU_ACCEL:-auto} == tcg || ! -w /dev/kvm ]]; then
    export WSOS_GATEWAY_RESPONSE_TIMEOUT_MS=300000
    # Первая страница Drupal под эмуляцией длиннее 30 с: столько по умолчанию
    # ждёт входная точка, а проверка здоровья — ещё меньше.
    sed -i "/^health = /d; s/max_execution_time=30\"/max_execution_time=300\"/; 1i gateway_deadline_ms = 0" "$manifest"
fi
own_names "$manifest" drupal bookstack
unset PHP_APP # рецепты tools/php: их выбирает tools/runtime-rootfs.sh
rootfs=$(tools/runtime-rootfs.sh "$manifest")
secrets=out/test-cms-secrets
data=out/test-cms-data.img
rm -rf "$secrets" "$data"
put() { mkdir -p "$secrets/program/$1"; cat >"$secrets/program/$1/$2"; }
put mariadb db_init <<'S'
CREATE DATABASE IF NOT EXISTS drupal CHARACTER SET utf8mb4;
CREATE USER IF NOT EXISTS 'drupal'@'127.0.0.1';
ALTER USER 'drupal'@'127.0.0.1' IDENTIFIED BY 'drupal-test' WITH MAX_USER_CONNECTIONS 12;
GRANT ALL PRIVILEGES ON drupal.* TO 'drupal'@'127.0.0.1';
CREATE DATABASE IF NOT EXISTS bookstack CHARACTER SET utf8mb4;
CREATE USER IF NOT EXISTS 'bookstack'@'127.0.0.1';
ALTER USER 'bookstack'@'127.0.0.1' IDENTIFIED BY 'bookstack-test' WITH MAX_USER_CONNECTIONS 12;
GRANT ALL PRIVILEGES ON bookstack.* TO 'bookstack'@'127.0.0.1';
S
for p in drupal-setup drupal drupal-cron; do put "$p" db_password <<<"drupal-test"; done
for p in bookstack-setup bookstack; do put "$p" db_password <<<"bookstack-test"; done
for p in drupal-setup bookstack-setup; do put "$p" admin_password <<<"Test-only-password-1"; done
truncate -s 2G "$data"
export ROOTFS=$rootfs MANIFEST=$manifest SECRETS=$secrets MEMORY=${MEMORY:-5G} SMP=${SMP:-2} CPU=max TIMEOUT=900 \
    APP_PORT=80 DATA_DISK=$data WSOS_RESTART=1
said() { tr -d '\r' <"$log" | grep -av 'metrics:\|Accepted\|Closing\|syscalls\|kernel heap' | grep -a "$1" | tail -"${2:-6}"; }
wait_log() { # wait_log ОБРАЗЕЦ СЕКУНД
    for ((i = 0; i < $2; i++)); do
        grep -aq "$1" "$log" && return 0
        sleep 1
    done
    return 1
}
clean_log() {
    tr -d '\r' <"$log" | grep -a "outside profile\|not in the profile\|unknown syscall\|EXCEPTION\|panic\|Fatal error" | grep -v "metrics:" | head -5 >out/test-cms-denied || true
    [[ ! -s out/test-cms-denied ]] || fail "в логе: $(cat out/test-cms-denied)"
}
healthy() {
    for ((i = 0; i < 600; i++)); do
        curl -sf --max-time 5 -o /dev/null "$drupal/healthz" && curl -sf --max-time 5 -o /dev/null "$bookstack/healthz" && return 0
        sleep 1
    done
    fail "системы не отвечают: $(said 'drupal\|bookstack\|mariadb' 12)"
}
cut() { kill -9 "$qemu"; wait "$qemu" 2>/dev/null || true; }

start_server cms
for ((n = 1; n <= ${CUTS:-2}; n++)); do
    # Сброс — по ходу установки Drupal: n-й раз позже прежнего.
    wait_log "mariadbd: ready for connections" 300 || fail "MariaDB: $(said mariadb)"
    sleep $((n * 4))
    ! grep -aq "drupal: installed" "$log" || { echo "ok   установка успела раньше сброса $n"; break; }
    cut
    echo "ok   сброс $n через $((n * 4)) с после старта базы"
    start_server cms out/test-cms.img
done
healthy
said "drupal: \|bookstack: " 8
clean_log
python3 -I tools/php/drupal.py "$drupal" || fail "Drupal: $(said 'drupal' 10)"
python3 -I tools/php/bookstack.py "$bookstack" || fail "BookStack: $(said 'bookstack' 10)"
for file in "$drupal/core/misc/drupal.js" "$drupal/robots.txt" "$bookstack/robots.txt" "$bookstack/dist/app.js"; do
    curl -sf -o /dev/null --max-time 60 "$file" || fail "$file не отдаётся"
done
not_from_program drupal /core/misc/drupal.js /robots.txt
# robots.txt BookStack пишет сам: это маршрут, а не файл.
not_from_program bookstack /dist/app.js
for file in core/modules/node/node.module core/core.services.yml core/themes/olivero/olivero.theme core/package.json; do
    [[ $(curl -s -o /dev/null -w '%{http_code}' --max-time 60 "$drupal/$file") == 404 ]] || fail "$file: исходник Drupal отдан"
done
echo "ok   файлы сайтов отдаёт входная точка, php -S — нет; исходники Drupal закрыты"
wait_log "drupal: cron done" 200 || fail "cron: $(said cron)"
echo "ok   cron Drupal заданием"
for app in "drupal $drupal/" "bookstack $bookstack/login"; do
    read -r name address <<<"$app"
    start=$(date +%s%N)
    seq 100 | xargs -P 8 -I{} curl -s -o /dev/null -w '%{http_code}\n' --max-time 120 "$address?x={}" | sort | uniq -c >out/test-cms-load
    [[ $(awk '$2 == 200 { print $1 }' out/test-cms-load) == 100 ]] || fail "$name, 100 страниц: $(cat out/test-cms-load)"
    echo "ok   $name: 100 страниц в 8 соединений за $((($(date +%s%N) - start) / 1000000)) мс"
done
clean_log
cut
start_server cms out/test-cms.img
healthy
python3 -I tools/php/drupal.py "$drupal" again || fail "Drupal после сброса: $(said 'drupal' 10)"
python3 -I tools/php/bookstack.py "$bookstack" again || fail "BookStack после сброса: $(said 'bookstack' 10)"
clean_log
echo "ok   сброс машины: обе системы на месте, вызовов вне профиля нет; $(curl -s "$url/metrics" | grep -E '^user_syscall_quiet' || true)"
qmp quit || true
wait "$qemu" 2>/dev/null || true
rm -rf "$secrets"
