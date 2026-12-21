#!/usr/bin/env bash
# Снимает системные вызовы Python (strace) в нескольких сценариях и сравнивает
# их с вызовами, которые уже есть в слое Linux WS-OS (kernel/src/user/syscall.rs).
# Результат — сводка вызовов.
#   PY   интерпретатор (по умолчанию python3)
#   OUT  каталог для трасс (по умолчанию out/py-trace)
set -euo pipefail
cd "$(dirname "$0")/.."
PY=${PY:-python3}
OUT=${OUT:-out/py-trace}
mkdir -p "$OUT"
grep -oE "^\s*SYS_[A-Z0-9_]+( \| SYS_[A-Z0-9_]+)* =>" kernel/src/user/syscall.rs \
    | grep -oE "SYS_[A-Z0-9_]+" | sed 's/SYS_//' | tr A-Z a-z | sort -u >"$OUT/wsos.txt"
cd "$OUT"
rm -f t.db trace-*.txt

# Имена файлов не должны совпадать с модулями стандартной библиотеки.
cat >py_threads.py <<'PY'
import concurrent.futures, hashlib, json, sqlite3
with concurrent.futures.ThreadPoolExecutor(4) as ex:
    print(sum(ex.map(lambda i: len(hashlib.sha256(bytes(10**6)).hexdigest()), range(8))))
db = sqlite3.connect("t.db")
db.execute("create table if not exists t(x)")
db.executemany("insert into t values(?)", [(i,) for i in range(1000)])
db.commit()
print(json.dumps({"n": db.execute("select count(*) from t").fetchone()[0]}))
PY
cat >py_httpserver.py <<'PY'
import http.server, threading, urllib.request
s = http.server.ThreadingHTTPServer(("127.0.0.1", 18097), http.server.SimpleHTTPRequestHandler)
threading.Thread(target=s.serve_forever, daemon=True).start()
print(len(urllib.request.urlopen("http://127.0.0.1:18097/").read()))
s.shutdown()
PY
cat >py_asyncio.py <<'PY'
import asyncio
async def handle(r, w):
    await r.readuntil(b"\r\n\r\n")
    w.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
    await w.drain(); w.close()
async def main():
    s = await asyncio.start_server(handle, "127.0.0.1", 18098)
    async with s:
        await asyncio.sleep(3)
asyncio.run(main())
PY
cat >py_subprocess.py <<'PY'
import subprocess, multiprocessing
print(subprocess.run(["true"]).returncode)
with multiprocessing.Pool(2) as p:
    print(p.map(abs, [-1, -2]))
PY

strace -f -qq -o trace-base.txt "$PY" -c pass
for s in threads httpserver subprocess; do strace -f -qq -o "trace-$s.txt" "$PY" "py_$s.py" >/dev/null 2>&1; done
(sleep 1; for _ in 1 2 3; do curl -s -o /dev/null --max-time 5 http://127.0.0.1:18098/; done) &
strace -f -qq -o trace-asyncio.txt "$PY" py_asyncio.py; wait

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
        if n == 'socket': detail['socket ' + line.split('(')[1].split(',')[0]] += 1
        if n == 'ioctl': detail['ioctl ' + re.search(r'ioctl\(\d+, (\w+)', line).group(1)] += 1
        if n in ('clone', 'clone3'): detail[n + (' поток' if 'CLONE_THREAD' in line else ' fork')] += 1
    # execve первой строки — запуск самой программы strace'ом.
    calls['execve'] -= 1
    missing = {k: v for k, v in calls.items() if k not in wsos and v > 0}
    print(f"{f[6:-4]}: различных {len(+calls)}, всего {sum(calls.values())}")
    print(f"  нет в WS-OS: {missing or '—'}")
    print(f"  подробности: {dict(detail)}")
PY
