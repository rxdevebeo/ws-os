#!/usr/bin/env bash
# Снимает системные вызовы хранилищ данных (strace) и сравнивает их с вызовами,
# которые уже есть в слое Linux WS-OS (kernel/src/user/syscall.rs). Результат —
# сводка.
#   BUN  путь к Bun (по умолчанию ~/.cache/wsos/bun/bun-linux-x64/bun)
#   OUT  каталог для трасс (по умолчанию out/db-trace)
#   MARIADB  каталог распакованного выпуска MariaDB (bintar linux-systemd x86_64;
#            по умолчанию ~/.cache/wsos/mariadb/x/mariadb-*). Нет каталога — сценарий пропускается.
# Нужны strace, redis-server, redis-benchmark, redis-cli (Redis — по желанию).
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
BUN=${BUN:-$HOME/.cache/wsos/bun/bun-linux-x64/bun}
OUT=${OUT:-out/db-trace}
MARIADB=${MARIADB:-$(ls -d "$HOME"/.cache/wsos/mariadb/x/mariadb-* 2>/dev/null | tail -1)}
mkdir -p "$OUT"
grep -oE "^\s*SYS_[A-Z0-9_]+( \| SYS_[A-Z0-9_]+)* =>" kernel/src/user/syscall.rs \
    | grep -oE "SYS_[A-Z0-9_]+" | sed 's/SYS_//' | tr A-Z a-z | sort -u >"$OUT/wsos.txt"
cd "$OUT"
rm -rf t.db* w.db* trace-*.txt mdb

cat >sq_mem.js <<'JS'
import { Database } from "bun:sqlite";
const db = new Database(":memory:");
db.run("create table kv(k text primary key, v blob)");
const ins = db.prepare("insert into kv values(?,?)");
db.transaction(() => { for (let i = 0; i < 20000; i++) ins.run("k" + i, "v".repeat(100)); })();
console.log(db.query("select count(*) c from kv").get());
JS
sed 's/":memory:"/"t.db"/' sq_mem.js >sq_file.js
sed 's/":memory:"/"w.db"/; s/db.run("create/db.run("pragma journal_mode=wal"); db.run("create/' sq_mem.js >sq_wal.js

strace -f -qq -o trace-bun-base.txt "$BUN" -e 'console.log(1)' >/dev/null
for s in sq_mem sq_file sq_wal; do strace -f -qq -o "trace-bun-$s.txt" "$BUN" "$s.js" >/dev/null; done

if command -v redis-server >/dev/null; then
    P=16399
    redis() {
        strace -f -qq -o "trace-redis-$1.txt" redis-server --port $P --save "" --dir "$PWD" "${@:2}" >/dev/null 2>&1 &
        sleep 1
    }
    redis ram --appendonly no
    redis-benchmark -p $P -q -n 20000 -t set,get,lpush,incr -P 16 >/dev/null
    redis-cli -p $P shutdown nosave >/dev/null; wait
    redis persist --appendonly yes --appendfsync everysec
    redis-benchmark -p $P -q -n 20000 -t set,get -P 16 >/dev/null
    redis-cli -p $P bgsave >/dev/null; sleep 1
    redis-cli -p $P bgrewriteaof >/dev/null; sleep 1
    redis-cli -p $P shutdown >/dev/null; wait
fi

if [[ -n $MARIADB && -x $MARIADB/bin/mariadbd ]]; then
    # Каталог данных — скриптом установки (shell и execve: на WS-OS — при сборке
    # образа), сервер — с tools/mariadb/my.cnf под strace: схема и процедура
    # (load.sql), 8 клиентов по 100 переводов, остановка SIGTERM. Проверка —
    # сумма остатков не меняется (5 000 000).
    mkdir -p mdb/data mdb/tmp
    "$MARIADB/scripts/mariadb-install-db" --no-defaults --basedir="$MARIADB" --datadir="$PWD/mdb/data" \
        --auth-root-authentication-method=normal --skip-test-db >mdb/install.log 2>&1
    P=13399
    sql() { "$MARIADB/bin/mariadb" -uroot -h127.0.0.1 -P$P "$@" 2>/dev/null; }
    strace -f -qq -o trace-mariadb.txt "$MARIADB/bin/mariadbd" --defaults-file="$root/tools/mariadb/my.cnf" \
        --basedir="$MARIADB" --datadir="$PWD/mdb/data" --tmpdir="$PWD/mdb/tmp" --port=$P \
        --pid-file="$PWD/mdb/m.pid" >mdb/server.log 2>&1 &
    for _ in $(seq 1 60); do sql -e 'select 1' >/dev/null && break; sleep 0.5; done
    sql <"$root/tools/mariadb/load.sql" >/dev/null
    pids=()
    for _ in $(seq 1 8); do
        (for _ in $(seq 1 100); do echo "CALL app.transfer($((RANDOM % 5000 + 1)), $((RANDOM % 5000 + 1)), 1.00);"; done | sql >/dev/null) &
        pids+=($!)
    done
    wait "${pids[@]}"
    echo "mariadb: переводов $(sql -N -e 'select count(*) from app.ledger'), сумма $(sql -N -e 'select sum(balance) from app.account')"
    kill -TERM "$(cat mdb/m.pid)"; wait
fi

python3 -I - wsos.txt trace-*.txt <<'PY' | tee analysis.txt
import re, sys, collections
wsos = set(open(sys.argv[1]).read().split())
for f in sys.argv[2:]:
    calls, detail = collections.Counter(), collections.Counter()
    for line in open(f):
        m = re.match(r'\d+\s+(?:<\.\.\. )?(\w+)\(', line)
        if not m:
            continue
        n = m.group(1); calls[n] += 1
        if n == 'fcntl': detail['fcntl ' + re.search(r'fcntl\(\d+, (\w+)', line).group(1)] += 1
        if n in ('clone', 'clone3'): detail[n + (' поток' if 'CLONE_THREAD' in line else ' fork')] += 1
        if n == 'mmap' and 'MAP_SHARED' in line: detail['mmap MAP_SHARED' + (' MAP_SYNC' if 'MAP_SYNC' in line else '')] += 1
        if n == 'socket': detail['socket ' + re.search(r'socket\((\w+)', line).group(1)] += 1
    # execve — запуск самой программы strace'ом, не вызов программы.
    missing = {k: v for k, v in calls.items() if k not in wsos and k != 'execve'}
    print(f"{f[6:-4]}: различных {len(calls)}, всего {sum(calls.values())}")
    print(f"  нет в WS-OS: {missing or '—'}")
    print(f"  подробности: {dict(detail)}")
PY
