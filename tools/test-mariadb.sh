#!/usr/bin/env bash
# Общая MariaDB и захваченная программа в QEMU (manifests/mariadb.toml): hog занимает соединения до
# отказа, держит транзакцию со снятыми сроками и грузит базу тяжёлыми
# запросами; shop продолжает переводы на своих таблицах. Чужие таблицы, DDL и
# настройки сервера hog не даются. Затем сброс машины: сумма остатков цела.
#   STORE=db  каталог данных MariaDB — в хранилище /db, а не на томе /data
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip mariadb: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN SEED_SQL=$PWD/tools/mariadb/shared.sql tools/mariadb-rootfs.sh)
data=out/test-mariadb-data.img
mkdir -p out
rm -f "$data"
truncate -s 2G "$data"
source tools/qemu-server.sh
MANIFEST=${MANIFEST:-manifests/mariadb.toml}
if [[ ${STORE:-data} == db ]]; then
    # tc.log (транзакции сразу в нескольких движках) сервер отображает mmap.
    sed 's|"--datadir=/data/mysql"|"--datadir=/db/mysql", "--log-tc=/tmp/tc.log"|; s|^\(data = "mariadb"\)$|\1\ndb = true\nenv = ["MYSQL_DIR=/db/mysql"]|; s|^profile = "mariadb"$|&\ndb = true|' \
        "$MANIFEST" >out/mariadb-db.toml
    MANIFEST=out/mariadb-db.toml
    export FILES_DISK=out/test-mariadb-db.img
    rm -f "$FILES_DISK"
    truncate -s 4G "$FILES_DISK"
fi
export ROOTFS=$rootfs MANIFEST MEMORY=4G SMP=${SMP:-2} CPU=max TIMEOUT=300 APP_PORT=3000 TLS_PORT=3100 DATA_DISK=$data QEMU_REBOOT=1 HOST_FLUSH=0
shop=http://127.0.0.1:$((HOST_PORT + 2))
hog=http://127.0.0.1:$((HOST_PORT + 3))
get() { curl --silent --show-error --fail-with-body --max-time "${2:-60}" "$1"; }
attempt() { # attempt SQL... — ответ базы на запросы hog в одном сеансе
    local args=() q
    for q in "$@"; do args+=(--data-urlencode "q=$q"); done
    curl --silent --show-error --max-time 100 --get "${args[@]}" "$hog/try"
}
denied() { # denied ОБРАЗЕЦ SQL...
    local want=$1 out
    shift
    out=$(attempt "$@")
    [[ $out =~ $want ]] || fail "hog: «$*» — $out"
}
up() {
    for ((i = 0; i < 300; i++)); do
        [[ $(get "$1/ready" 5 2>/dev/null) == ok ]] && return 0
        sleep 1
    done
    fail "$1 не отвечает: $(get "$1/ready" 5 2>&1 | head -3) $(tr -d '\r' <"$log" | grep -a 'mariadb\|seed' | tail -8)"
}
start_server mariadb
up "$shop"
up "$hog"
echo "ok   MariaDB на WS-OS отвечает обеим программам (/${STORE:-data})"
if [[ ${STORE:-data} == db ]]; then
    log_has "db: .*mounted on /db" && (($(metric db_commits) > 0)) || fail "база не в /db"
fi

out=$(get "$hog/root")
[[ $out == *"denied"* || $out == *"not allowed"* ]] || fail "hog вошла под root без пароля: $out"
# Регулярные выражения: JIT библиотеки без исполняемой памяти заменяет разбор.
out=$(attempt "SELECT IF('wsos-42' REGEXP '^ws(os|x)-[0-9]+$' AND REGEXP_REPLACE('a1b22', '[0-9]+', '#') = 'a#b#', 1, (SELECT 1 UNION SELECT 2))")
[[ $out == ok* ]] || fail "REGEXP: $out"
echo "ok   hog: под root без пароля не войти"
denied "denied" "SELECT * FROM shop.account"
denied "denied" "CREATE TABLE hog.t (id INT)"
denied "denied" "DROP TABLE hog.rows_"
denied "denied" "SET GLOBAL max_connections = 1"
denied "denied" "FLUSH TABLES WITH READ LOCK"
denied "denied" "SELECT 1 INTO OUTFILE '/tmp/x'"
denied "denied" "LOCK TABLES rows_ WRITE"
denied "execution time limit" "SELECT SUM(SHA2(CONCAT(a.id, b.id, d.id), 512) LIKE '0%') FROM rows_ a, rows_ b, rows_ d"
echo "ok   hog: чужие таблицы, DDL, настройки сервера и долгий запрос — отказ"
denied "execution time limit" "SELECT SLEEP(15)"
# Срок пользователя — только начальное значение сеанса: программа его снимает.
[[ $(attempt "SET SESSION max_statement_time = 0" "SELECT SLEEP(15)") == ok ]] ||
    fail "MAX_STATEMENT_TIME сеансом не снимается"

alone=$(get "$shop/lat?s=15" 100) || fail "shop одна: $alone"
out=$(get "$hog/connect?n=30" 100) || fail "hog connect: $out"
echo "     hog: 30 соединений — $out"
open=$(python3 -I -c 'import json,sys; print(json.loads(sys.argv[1])["open"])' "$out")
((open >= 1 && open <= 8)) || fail "hog открыл $open соединений"
[[ $(metric user_outbound_conns_denied) -ge 20 ]] || fail "ядро отказало $(metric user_outbound_conns_denied) раз"
get "$hog/lock" >/dev/null || fail "hog lock"
held=$(get "$shop/lat?s=15" 100) || fail "shop рядом с чужой транзакцией: $held"
get "$hog/load" >/dev/null || fail "hog load"
loaded=$(get "$shop/lat?s=25" 100) || fail "shop рядом с тяжёлыми запросами: $loaded"
echo "     shop: одна — $alone; hog держит соединения и транзакцию — $held; ещё и тяжёлые запросы — $loaded (число p50 p99 max, мс)"
echo "     hog: $(get "$hog/status")"
awk -v a="$(cut -d' ' -f3 <<<"$alone")" -v b="$(cut -d' ' -f3 <<<"$held")" 'BEGIN { exit !(b <= 2 * a + 150) }' ||
    fail "p99 рядом с чужой транзакцией: $held против $alone"
get "$hog/rest" >/dev/null || fail "hog rest"
sleep 12
get "$hog/load?endless=1" >/dev/null || fail "hog load без срока"
endless=$(get "$shop/lat?s=25" 100) || fail "shop рядом с запросами без срока: $endless"
echo "     запросы без срока — $endless"
# Процессор базы общий: замедление есть, отказов и остановки быть не должно.
for n in "${loaded%% *}" "${endless%% *}"; do
    ((n >= 20)) || fail "shop рядом с тяжёлыми запросами: $loaded; $endless"
done
get "$hog/release" >/dev/null || fail "hog release"
# Соединения закрыты, но начатое база считает дальше: помогает KILL USER.
echo "     hog закрыла соединения — $(get "$shop/lat?s=15" 100)"
echo "ok   соединения и транзакция hog соседке не мешают, под тяжёлыми запросами она работает"

get "$shop/lat?s=3" >/dev/null || fail "shop после hog"
read -r sum rows <<<"$(get "$shop/sum")"
[[ $sum == 100000.00 ]] || fail "сумма остатков $sum"
# Сразу после ответа: innodb_flush_log_at_trx_commit = 1, подтверждённое — на диске.
qmp system_reset >/dev/null || fail "qmp system_reset"
sleep 5
up "$shop"
read -r after kept <<<"$(get "$shop/sum")"
[[ $after == 100000.00 && $kept -ge $rows ]] || fail "после сброса: сумма $after, строк $kept из $rows"
echo "ok   сброс машины: сумма остатков $after, строк журнала $kept"

# Штатное выключение: SIGTERM забирает поток сигналов (rt_sigtimedwait), база
# закрывается сама, а не по SIGKILL через stop_timeout_s.
qmp system_powerdown >/dev/null || fail "qmp system_powerdown"
for ((i = 0; i < 90; i++)); do
    grep -aq "mariadbd: Shutdown complete" "$log" && break
    sleep 1
done
log_has "mariadbd: Shutdown complete" || fail "SIGTERM не остановил MariaDB: $(grep -a mariadb "$log" | tail -5)"
echo "ok   выключение: MariaDB закрылась по SIGTERM"
if [[ ${STORE:-data} == db ]]; then
    log_lacks "db: .*\(ERROR\|failed\|damaged\)" || fail "жалобы хранилища /db"
fi
