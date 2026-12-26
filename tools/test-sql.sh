#!/usr/bin/env bash
# Запрос к MariaDB с консоли (sql, sql write, wsos sql; kernel/src/apps.rs,
# run_sql) в QEMU:
#   - SELECT отвечает в сеанс, строки не попадают в лог; кириллица цела;
#   - запись под db-read отклоняет база, под sql write она проходит;
#   - run, чужое задание, пустой и слишком длинный запрос — отказ;
#   - ключи: can=sql читает, не пишет; restart и role=agent не читают;
#   - ядро держит срок, размер ответа, одно выполнение сразу и убивает клиента,
#     когда сеанс закрыт;
#   - в журнале — сумма запроса, а не текст.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip sql: нет $BUN"; exit 0; }
source tools/env.sh
export HOST_PORT=${HOST_PORT:-19180} WSOS_RESTART=1
source tools/qemu-server.sh
work=out/test-sql
keys=$work/ssh
secrets=$work/secrets
rm -rf "$work"
mkdir -p "$keys" "$secrets/audit" "$secrets/program/db-read" "$secrets/program/db-write"
for name in host_ed25519 client reader restarter agent; do ssh-keygen -q -t ed25519 -N "" -C "$name" -f "$keys/$name"; done
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
python3 -c 'import secrets; print(secrets.token_hex(32))' >"$secrets/audit/key"
for who in read write; do
    printf '[client]\nhost=127.0.0.1\nport=3306\nuser=app_%s\npassword=%s-test\ndatabase=app\n' "$who" "$who" \
        >"$secrets/program/db-$who/db_$who"
done
cat >"$work/seed.sql" <<'EOF'
CREATE DATABASE app CHARACTER SET utf8mb4;
CREATE TABLE app.t (id INT PRIMARY KEY, v TEXT) ENGINE=InnoDB;
INSERT INTO app.t VALUES (1, 'secret-row'), (2, CONVERT(X'D18FD0B1D0BBD0BED0BAD0BE' USING utf8mb4));
FLUSH PRIVILEGES;
CREATE USER 'app_read'@'127.0.0.1' IDENTIFIED BY 'read-test' WITH MAX_USER_CONNECTIONS 2;
GRANT SELECT, SHOW VIEW ON app.* TO 'app_read'@'127.0.0.1';
CREATE USER 'app_write'@'127.0.0.1' IDENTIFIED BY 'write-test' WITH MAX_USER_CONNECTIONS 2;
GRANT SELECT, INSERT, UPDATE, DELETE ON app.* TO 'app_write'@'127.0.0.1';
EOF
rootfs=$(BUN=$BUN SEED_SQL=$PWD/$work/seed.sql tools/mariadb-rootfs.sh)
python3 -I - manifests/mariadb.toml "$work/m.toml" <<'EOF'
import re, sys
text = open(sys.argv[1], encoding="utf-8").read()
# Из общего манифеста — база и её засев, без магазина и захваченной программы.
parts = re.split(r"(?m)^(?=\[)", text)
keep = [p for p in parts if p.startswith(("[job.seed]", "[program.mariadb]"))]
job = '''[job.db-{0}]
command = ["/bin/mariadb", "--defaults-file=/run/secrets/db_{0}", "--batch", "--sandbox", "--skip-local-infile", "--skip-ssl", "--default-character-set=utf8mb4"]
profile = "mariadb"
noexec = true
outbound = ["127.0.0.1:3306"]
secrets = ["db_{0}"]
after = ["mariadb"]
console = true
sql = "{0}"
timeout_s = {1}
memory_mib = 64

'''
open(sys.argv[2], "w", encoding="utf-8").write(
    "volume = true\naudit = true\n\n" + "\n".join(keep) + "\n" + job.format("read", 15) + job.format("write", 80))
EOF
truncate -s 2G "$work/data.img"
export ROOTFS=$rootfs SECRETS=$secrets MANIFEST=$work/m.toml MEMORY=3G CPU=max SMP=2 TIMEOUT=300 DATA_DISK=$work/data.img
as() { # as КЛЮЧ КОМАНДА... — stdin теста идёт команде
    local key=$1
    shift
    timeout 90 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none -i "$keys/$key" wsos@127.0.0.1 "$@"
}
# logged ОБРАЗЕЦ — ждёт строку: порт с логом отстаёт от событий.
logged() {
    local i
    for ((i = 0; i < 60; i++)); do
        grep -aq -- "$1" <<<"$(tr -d '\r' <"$log")" && return 0
        sleep 1
    done
    return 1
}
query() { as "$1" sql "${@:3}" <<<"$2"; }
# refused ОБРАЗЕЦ КЛЮЧ ЗАПРОС СЛОВА...
refused() {
    local want=$1 out
    shift
    out=$(query "$@") && fail "$*: выполнено: ${out: -300}"
    grep -q -- "$want" <<<"$out" || fail "$*: нет «$want»: ${out: -300}"
}
start_server sql
for ((i = 0; ; i++)); do
    out=$(query client "SELECT 1" db-read 2>&1) && break
    ((i < 60)) || fail "база не отвечает: $out"
    sleep 2
done

# 1. Чтение.
out=$(query client "SELECT id, v FROM t ORDER BY id" db-read) || fail "SELECT: $out"
[[ $out == $'id\tv\n1\tsecret-row\n2\tяблоко' ]] || fail "SELECT: $out"
[[ $(query client "SELECT v FROM t WHERE id = 1" --json db-read 2>&1) == *json* ]] || fail "sql --json не отклонён"
echo "ok   SELECT отвечает в сеанс, кириллица цела"

# 2. Запись под читателем отклоняет база, под db-write проходит.
refused "INSERT command denied" client "INSERT INTO t VALUES (3, 'x')" db-read
refused "DROP command denied" client "DROP TABLE t" db-read
refused "ERROR 1064" client "SELEKT 1" db-read
refused "code: not-found" client "SELECT 1" db-write
refused "code: not-found" client "SELECT 1" write db-read
out=$(query client "INSERT INTO t VALUES (3, 'written')" write db-write) || fail "sql write: $out"
out=$(query client "UPDATE t SET v = 'again' WHERE id = 3; SELECT v FROM t WHERE id = 3" write --json db-write) || fail "sql write --json: $out"
[[ $(python3 -I -c 'import json, sys; print(json.load(sys.stdin)["text"])' <<<"$out") == $'v\nagain' ]] || fail "sql write --json: $out"
[[ $(query client "SELECT v FROM t WHERE id = 3" db-read) == $'v\nagain' ]] || fail "запись не видна"
echo "ok   писать под db-read не даёт база, sql write пишет"

# 3. Мимо команды и с негодным запросом.
out=$(as client run db-read </dev/null) && fail "run: $out"
grep -q "takes a query" <<<"$out" || fail "run: $out"
refused "is empty" client "" db-read
out=$(head -c 70000 /dev/zero | tr '\0' ' ' | as client sql db-read) && fail "длинный запрос: $out"
grep -q "too long" <<<"$out" || fail "длинный запрос: $out"
echo "ok   run, пустой и длинный запрос — отказ"

# 4. Права ключей.
as client key add "can=sql expires=1d $(cat "$keys/reader.pub")" </dev/null >/dev/null || fail "key add reader"
as client key add "can=restart expires=1d $(cat "$keys/restarter.pub")" </dev/null >/dev/null || fail "key add restarter"
as client key add "role=agent expires=1d $(cat "$keys/agent.pub")" </dev/null >/dev/null || fail "key add agent"
[[ $(query reader "SELECT 7" db-read) == $'7\n7' ]] || fail "can=sql не читает"
refused "code: denied" reader "DELETE FROM t" write db-write
refused "code: denied" restarter "SELECT 1" db-read
refused "code: denied" agent "SELECT 1" db-read
echo "ok   can=sql читает и не пишет; can=restart и role=agent — отказ"

# 5. Пределы ядра. Размер — заданием с большим сроком: 8 МиБ в эмуляторе идут долго.
refused "answer is cut" client "WITH RECURSIVE n AS (SELECT 1 i UNION ALL SELECT i + 1 FROM n WHERE i < 900) SELECT REPEAT('x', 20000) FROM n" write db-write
query client "SELECT SLEEP(12)" db-read >/dev/null &
slow=$!
sleep 4
refused "code: busy" client "SELECT 1" db-read
wait "$slow" || fail "SLEEP(12) в пределах срока не выполнен"
started=$SECONDS
refused "stopped after 15 s" client "SET SESSION max_statement_time = 0; SELECT SLEEP(60)" db-read
((SECONDS - started < 45)) || fail "срок держался $((SECONDS - started)) с"
# Сеанс закрыт посреди запроса: клиент базы не остаётся.
timeout 4 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
    -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none -i "$keys/client" wsos@127.0.0.1 sql db-read <<<"SELECT SLEEP(14)" >/dev/null && fail "сеанс не оборван"
sleep 3
[[ $(query client "SELECT 8" db-read) == $'8\n8' ]] || fail "после обрыва запрос не проходит"
# В логе уже есть сумма последнего запроса — значит, и всё, что было до него.
sum=$(printf 'SELECT 8\n' | sha256sum | cut -d' ' -f1)
logged "ssh-sql .*sha256=$sum" || fail "в журнале нет последнего запроса"
killed=$(tr -d '\r' <"$log" | grep -ac "process-exit program=db-read.*code=137") || true
# Первый — по сроку, второй — вместе с сеансом.
[[ $killed == 2 ]] || fail "клиент базы пережил сеанс: убито $killed"
echo "ok   ядро держит срок, размер и одно выполнение; с сеансом уходит и клиент"

# 6. Лог и журнал.
grep -aq "secret-row\|яблоко" <<<"$(tr -d '\r' <"$log")" && fail "строки базы попали в лог"
sum=$(printf 'SELECT 7\n' | sha256sum | cut -d' ' -f1)
grep -q "db-read sha256=$sum bytes=9" <<<"$(tr -d '\r' <"$log" | grep -a "ssh-sql")" || fail "в журнале нет суммы запроса"
grep -aq "SELECT 7\|SLEEP(60)" <<<"$(tr -d '\r' <"$log")" && fail "в журнале текст запроса"
log_lacks "profile-denied" || fail "профиль mariadb тесен клиенту"
echo "ok   в логе нет строк базы, в журнале — сумма запроса, а не текст"

# 7. Команда wsos.
if [[ -n ${WSOS_CLI:-} ]]; then
    export WSOS_SSH_INSECURE=1 WSOS_SSH_KEY=$keys/client WSOS_SSH_PORT=$((HOST_PORT + 1))
    [[ $("$WSOS_CLI" sql wsos@127.0.0.1 db-read "SELECT v FROM t WHERE id = 2") == $'v\nяблоко' ]] || fail "wsos sql"
    grep -q "db-write.*(sql write)" <<<"$("$WSOS_CLI" sql wsos@127.0.0.1 </dev/null)" || fail "wsos sql: список заданий"
    out=$("$WSOS_CLI" sql wsos@127.0.0.1 db-read "DELETE FROM t" 2>&1) && fail "wsos sql: запись прошла"
    grep -q "DELETE command denied" <<<"$out" || fail "wsos sql: $out"
    "$WSOS_CLI" sql wsos@127.0.0.1 db-write "DELETE FROM t WHERE id = 3" --write || fail "wsos sql --write"
    echo "ok   wsos sql"
fi
