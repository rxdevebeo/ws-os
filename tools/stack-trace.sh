#!/usr/bin/env bash
# Трассы стека веб-приложения (strace) и пределы SQLite.
# Сценарии внутри Bun: FTS5 + JSON, очередь задач на SQLite с Worker'ами,
# WebSocket pub/sub, пароли и HMAC. Внешние программы: NATS (JetStream),
# Caddy (обратный прокси к Bun и статика), Litestream (реплика SQLite),
# Meilisearch. Затем — скорость записи и чтения SQLite (bench.js, readers.js).
#   BUN    путь к Bun (по умолчанию ~/.cache/wsos/bun/bun-linux-x64/bun)
#   STACK  каталог с nats-server, caddy, litestream, meilisearch
#          (по умолчанию ~/.cache/wsos/stack/bin).
#          Нет программы — её сценарий пропускается.
#   OUT    каталог для трасс (по умолчанию out/stack-trace)
set -euo pipefail
cd "$(dirname "$0")/.."
src=$PWD/tools/stack
BUN=${BUN:-$HOME/.cache/wsos/bun/bun-linux-x64/bun}
STACK=${STACK:-$HOME/.cache/wsos/stack/bin}
OUT=${OUT:-out/stack-trace}
mkdir -p "$OUT"
grep -oE "^\s*SYS_[A-Z0-9_]+( \| SYS_[A-Z0-9_]+)* =>" kernel/src/user/syscall.rs \
    | grep -oE "SYS_[A-Z0-9_]+" | sed 's/SYS_//' | tr A-Z a-z | sort -u >"$OUT/wsos.txt"
cd "$OUT"
out=$PWD
rm -rf trace-*.txt ./*.db* js rep meili-data www
cp "$src"/* .

# Сервер под strace в фоне; остановка — по PID процесса под strace
# (pkill -f совпал бы с командной строкой самого скрипта).
traced() { strace -f -qq -o "trace-$1.txt" "${@:2}" >"$1.log" 2>&1 & TRACER=$!; }
stop() { kill -INT "$(pgrep -P "$TRACER")" 2>/dev/null || true; wait "$TRACER" || true; }

for s in fts queue pubsub auth; do timeout 60 strace -f -qq -o "trace-$s.txt" "$BUN" "$s.js"; done

if [[ -x $STACK/nats-server ]]; then
    traced nats "$STACK/nats-server" -p 14222 -js -sd "$out/js"; sleep 1.5
    timeout 20 "$BUN" natsc.js; stop
fi
if [[ -x $STACK/caddy ]]; then
    mkdir -p www && echo "<h1>static</h1>" >www/index.html
    "$BUN" be.js & BE=$!
    traced caddy "$STACK/caddy" run --config Caddyfile --adapter caddyfile; sleep 2
    for _ in $(seq 20); do
        curl -s -o /dev/null http://127.0.0.1:18094/api/x
        curl -s -o /dev/null -H 'Accept-Encoding: gzip' http://127.0.0.1:18094/
    done
    stop; wait "$BE" || true
fi
if [[ -x $STACK/litestream ]]; then
    printf 'dbs:\n  - path: %s/app.db\n    replicas:\n      - type: file\n        path: %s/rep\n' "$out" "$out" >ls.yml
    "$BUN" -e 'import {Database} from "bun:sqlite"; const d=new Database("app.db"); d.run("pragma journal_mode=wal"); d.run("create table t(x)")'
    traced litestream "$STACK/litestream" replicate -config ls.yml; sleep 1.5
    "$BUN" lsw.js; sleep 3; stop
fi
if [[ -x $STACK/meilisearch ]]; then
    traced meili "$STACK/meilisearch" --db-path "$out/meili-data" --http-addr 127.0.0.1:17700 --no-analytics --env development; sleep 3
    python3 -I -c "import json; print(json.dumps([{'id':i,'title':'doc %d'%i,'body':'ядро сеть очередь поиск '*(i%5+1)} for i in range(2000)]))" >docs.json
    curl -s -X POST -H 'Content-Type: application/json' --data-binary @docs.json http://127.0.0.1:17700/indexes/docs/documents >/dev/null; sleep 4
    curl -s -X POST -H 'Content-Type: application/json' -d '{"q":"очередь","limit":1}' http://127.0.0.1:17700/indexes/docs/search | head -c 120; echo
    stop
fi

python3 -I - wsos.txt trace-*.txt <<'PY' | tee analysis.txt
import re, sys, collections
wsos = set(open(sys.argv[1]).read().split())
for f in sys.argv[2:]:
    calls, detail, biggest = collections.Counter(), collections.Counter(), 0
    for line in open(f):
        m = re.match(r'\d+\s+(?:<\.\.\. )?(\w+)\(', line)
        if not m:
            continue
        n = m.group(1); calls[n] += 1
        if n == 'fcntl': detail['fcntl ' + re.search(r'fcntl\(\d+, (\w+)', line).group(1)] += 1
        if n == 'socket': detail['socket ' + line.split('(')[1].split(',')[0]] += 1
        if n in ('clone', 'clone3'): detail[n + (' поток' if 'CLONE_THREAD' in line else ' fork')] += 1
        if n == 'mmap':
            if 'MAP_SHARED' in line: detail['mmap MAP_SHARED'] += 1
            m2 = re.search(r'mmap\(\w+, (\d+)', line)
            if m2: biggest = max(biggest, int(m2.group(1)))
    # execve — запуск программы strace'ом; restart_syscall — перезапуск вызова после сигнала.
    missing = {k: v for k, v in calls.items() if k not in wsos and k not in ('execve', 'restart_syscall')}
    print(f"{f[6:-4]}: различных {len(calls)}, всего {sum(calls.values())}, крупнейший mmap {biggest >> 20} МиБ")
    print(f"  нет в WS-OS: {missing or '—'}")
    print(f"  подробности: {dict(detail)}")
PY

echo "== SQLite: запись и чтение (WAL)" | tee -a analysis.txt
for d in /dev/shm "$out"; do for s in NORMAL FULL; do "$BUN" bench.js "$d" "$s" | tee -a analysis.txt; done; done
"$BUN" readers.js | tee -a analysis.txt

echo "== SQLite: системных вызовов на операцию (между метками MARK)" | tee -a analysis.txt
for m in wal wal-mmap wal-excl wal-excl-mmap; do for op in write read; do
    strace -f -qq -o trace-modes.tmp "$BUN" modes.js "$m" "$op" 2>/dev/null
    python3 -I - trace-modes.tmp "$m" "$op" <<'PY' | tee -a analysis.txt
import re, sys, collections
lines = open(sys.argv[1]).read().splitlines()
a, b = [i for i, l in enumerate(lines) if 'MARK' in l and 'write(2' in l][:2]
c = collections.Counter(m.group(1) for l in lines[a + 1:b] if (m := re.match(r'\d+\s+(?:<\.\.\. )?(\w+)\(', l)))
print(f"{sys.argv[2]:14} {sys.argv[3]:5} на операцию {sum(c.values()) / 2000:5.2f}", {k: round(v / 2000, 2) for k, v in c.most_common(4)})
PY
done; done
rm -f trace-modes.tmp
echo "разбор: $out/analysis.txt"
