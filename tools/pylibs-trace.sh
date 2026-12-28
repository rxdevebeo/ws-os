#!/usr/bin/env bash
# Трассы библиотек Python (strace): веб-серверы и
# фреймворки, ORM и сериализация, клиенты сервисов, криптография, очереди задач.
# Сравнение — с вызовами слоя Linux WS-OS (kernel/src/user/syscall.rs).
#   VENV  окружение с пакетами (по умолчанию ~/.cache/wsos/pylibs/venv). Собрать:
#           python3 -m venv ~/.cache/wsos/pylibs/venv
#           ~/.cache/wsos/pylibs/venv/bin/pip install --only-binary=:all: --require-hashes -r tools/pylibs/requirements.lock
#         Новые версии выбирает tools/pylibs/pick.py (не моложе 14 дней),
#         суммы к ним — tools/pylibs/hashes.py.
#   OUT   каталог для трасс (по умолчанию out/pylibs-trace)
# Нужны strace, curl, redis-server (брокер для celery и dramatiq, клиент redis-py).
set -euo pipefail
cd "$(dirname "$0")/.."
src=$PWD/tools/pylibs
VENV=${VENV:-$HOME/.cache/wsos/pylibs/venv}
OUT=${OUT:-out/pylibs-trace}
PY=$VENV/bin/python
mkdir -p "$OUT"
grep -oE "^\s*SYS_[A-Z0-9_]+( \| SYS_[A-Z0-9_]+)* =>" kernel/src/user/syscall.rs \
    | grep -oE "SYS_[A-Z0-9_]+" | sed 's/SYS_//' | tr A-Z a-z | sort -u >"$OUT/wsos.txt"
cd "$OUT"
rm -f trace-*.txt ./*.db
cp "$src"/*.py .
export PYTHONPATH=$PWD PYTHONDONTWRITEBYTECODE=1
P=18091
REDIS_PORT=16398; export REDIS_PORT

# Сервисы-собеседники без трассы: Redis, простой HTTP-сервер, заглушка S3 и Sentry.
redis-server --port $REDIS_PORT --save "" --appendonly no >/dev/null 2>&1 & REDIS=$!
python3 -m http.server 18092 --bind 127.0.0.1 >/dev/null 2>&1 & HTTP=$!
python3 -I stub_http.py 18093 >/dev/null 2>&1 & STUB=$!  # заглушка S3 и Sentry
trap 'kill $REDIS $HTTP $STUB 2>/dev/null || true' EXIT
sleep 1

# Сервер под strace в фоне. Остановка: SIGINT главному процессу программы,
# через 10 с — SIGKILL всему дереву (воркеры uvicorn, gunicorn, celery держат
# strace, пока живы). strace ищется по командной строке: pgrep -P "$!" не годится,
# при установленном trap bash оставляет между ними оболочку.
traced() { NAME=$1; strace -f -qq -o "trace-$1.txt" "${@:2}" >"$1.log" 2>&1 & TRACER=$!; }
tree() { local c; for c in $(pgrep -P "$1"); do echo "$c"; tree "$c"; done; }
stop() {
    local s; s=$(pgrep -f "^strace -f -qq -o trace-$NAME.txt" | head -1)
    [[ -n $s ]] && pkill -INT -P "$s" || true
    for _ in $(seq 20); do kill -0 "$TRACER" 2>/dev/null || break; sleep 0.5; done
    [[ -n $s ]] && kill -KILL $(tree "$s") 2>/dev/null || true
    wait "$TRACER" || true
}
hit() {
    for _ in $(seq 10); do
        curl -s -o /dev/null --max-time 5 "http://127.0.0.1:$P/healthz" || echo "$NAME: нет ответа"
        curl -s -o /dev/null --max-time 5 -H 'Content-Type: application/json' -d '{"name":"a","qty":2}' "http://127.0.0.1:$P/items" || true
    done
}

traced uvicorn-std "$VENV/bin/uvicorn" app_asgi:app --port $P --loop uvloop --http httptools; sleep 2; hit; stop
traced uvicorn-pure "$VENV/bin/uvicorn" app_asgi:app --port $P --loop asyncio --http h11; sleep 2; hit; stop
traced uvicorn-workers "$VENV/bin/uvicorn" app_asgi:app --port $P --workers 2; sleep 10; hit; stop
traced granian "$VENV/bin/granian" --interface asgi --port $P --workers 1 app_asgi:app; sleep 6; hit; stop
traced gunicorn "$VENV/bin/gunicorn" -w 1 -b 127.0.0.1:$P app_wsgi:app; sleep 4; hit; stop

for s in django_orm flask_dev data security media upload; do strace -f -qq -o "trace-$s.txt" "$PY" "$s.py" >"$s.log" 2>&1; done
strace -f -qq -o trace-cloud.txt "$PY" cloud.py 18093 >cloud.log 2>&1
strace -f -qq -o trace-clients.txt "$PY" clients.py $REDIS_PORT http://127.0.0.1:18092/ >clients.log 2>&1

traced celery-solo "$VENV/bin/celery" -A tasks worker -P solo --without-mingle --without-gossip --without-heartbeat -l warning; sleep 3
"$PY" -c 'from tasks import add; print(add.delay(2, 3).get(timeout=20))' || true; stop
traced celery-prefork "$VENV/bin/celery" -A tasks worker -c 2 --without-mingle --without-gossip --without-heartbeat -l warning; sleep 8
"$PY" -c 'from tasks import add; print(add.delay(2, 3).get(timeout=20))' || true; stop
traced dramatiq "$VENV/bin/dramatiq" tasks --processes 1 --threads 2; sleep 3
"$PY" -c 'from tasks import mul; mul.send(6, 7)' || true; sleep 3; stop

python3 -I - wsos.txt trace-*.txt <<'PY' | tee analysis.txt
import re, sys, collections
wsos = set(open(sys.argv[1]).read().split())
for f in sys.argv[2:]:
    calls, detail, sos = collections.Counter(), collections.Counter(), set()
    for line in open(f):
        m = re.match(r'\d+\s+(?:<\.\.\. )?(\w+)\(', line)
        if not m:
            continue
        n = m.group(1); calls[n] += 1
        if n == 'socket': detail['socket ' + line.split('(')[1].split(',')[0]] += 1
        if n in ('clone', 'clone3'): detail[n + (' поток' if 'CLONE_THREAD' in line else ' fork')] += 1
        if n == 'openat' and '.so' in line and '= -1' not in line:
            m2 = re.search(r'"([^"]+\.so[^"]*)"', line)
            if m2 and 'site-packages' in m2.group(1): sos.add(m2.group(1).split('site-packages/')[1].split('/')[0])
    calls['execve'] -= 1  # запуск самой программы strace'ом
    missing = {k: v for k, v in calls.items() if k not in wsos and k != 'restart_syscall' and v > 0}
    print(f"{f[6:-4]}: различных {len(+calls)}, всего {sum(calls.values())}")
    print(f"  нет в WS-OS: {missing or '—'}")
    print(f"  подробности: {dict(detail)}")
    print(f"  расширения: {', '.join(sorted(sos)) or '—'}")
PY
