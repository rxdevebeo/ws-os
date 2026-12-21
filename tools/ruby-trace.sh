#!/usr/bin/env bash
# Трасса Ruby (strace) под musl: tools/ruby/check.rb, подготовка базы Rails и
# Puma одним процессом с очередью Solid Queue в потоках — страницы, вложение,
# WebSocket, параллельные запросы (tools/ruby/site.py), остановка по SIGTERM;
# то же с jemalloc.
# Приложение (/app, /usr) — только для чтения, запись — в /data и /tmp,
# как в WS-OS. Печатает вызовы, которых нет в ядре и в профиле ruby.
#   STRACE  путь к strace, OUT — каталог (по умолчанию ~/.cache/wsos/ruby-trace)
set -euo pipefail
cd "$(dirname "$0")/.."
STRACE=${STRACE:-strace}
OUT=${OUT:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/ruby-trace}
root=$(tools/ruby/app.sh)
mkdir -p "$OUT/data" "$OUT/tmp" "$root/data"
rm -rf "$OUT"/data/* "$OUT"/tmp/* "$OUT"/trace-*.txt "$OUT"/*.log
cp tools/ruby/check.rb "$root/src/"
port=18191
# inside ИМЯ [ПЕРЕМЕННАЯ=ЗНАЧЕНИЕ…] ФАЙЛ АРГУМЕНТЫ… — ruby под strace.
inside() {
    exec unshare -rmpf --kill-child bash -c 'r=$1 o=$2 s=$3 n=$4; shift 4
        mount --bind "$r" "$r"; mount -o remount,ro,bind "$r"
        mount --rbind /dev "$r/dev"; mount --rbind /proc "$r/proc"
        mount --bind "$o/data" "$r/data"; mount --bind "$o/tmp" "$r/tmp"
        env=(); while [[ $1 == *=* ]]; do env+=("$1"); shift; done
        exec "$s" -f -qq -ttt -s 80 -o "$o/trace-$n.txt" env -i PATH=/usr/bin:/bin HOME=/tmp LANG=C.UTF-8 RAILS_ENV=production \
            SECRET_KEY_BASE=0123456789abcdef0123456789abcdef BUNDLE_GEMFILE=/app/Gemfile BUNDLE_PATH=/app/vendor/bundle RUBYOPT=-rbundler/setup \
            RAILS_LOG_TO_STDOUT=1 BOOTSNAP_READONLY=1 "${env[@]}" /usr/sbin/chroot "$r" /bin/sh -c "cd /app && exec /usr/bin/ruby \"\$@\"" ruby "$@"' \
        _ "$root" "$OUT" "$(command -v "$STRACE")" "$@"
}
(inside check /src/check.rb) >"$OUT/check.log" 2>&1 || { tail -5 "$OUT/check.log"; echo "check.rb: ошибка"; }
tail -2 "$OUT/check.log"
(inside prepare /app/bin/rails db:prepare) >"$OUT/prepare.log" 2>&1 || { tail -20 "$OUT/prepare.log"; exit 1; }
base=http://127.0.0.1:$port
serve() { # serve ИМЯ [ПЕРЕМЕННЫЕ…]
    local name=$1 server id tracer
    inside "$@" PORT=$port /app/vendor/bundle/ruby/3.4.0/bin/puma -C config/puma.rb >"$OUT/$name.log" 2>&1 &
    server=$!
    trap 'kill -KILL '$server' 2>/dev/null || true' EXIT
    for _ in $(seq 150); do curl -sf -o /dev/null "$base/up" && break; sleep 0.2; done
    curl -sf -o /dev/null "$base/up" || { tail -20 "$OUT/$name.log"; echo "$name: не отвечает"; return 1; }
    id=$(python3 -I tools/ruby/site.py "$base" new "Привет") || { echo "$name: $id"; return 1; }
    python3 -I tools/ruby/site.py "$base" load 30
    sleep 3 # простой: что делают фоновые потоки
    tracer=$(pgrep -f "^[^ ]*strace .*trace-$name.txt" | head -1)
    pkill -TERM -P "$tracer" # главный процесс Ruby
    for _ in $(seq 50); do kill -0 "$server" 2>/dev/null || break; sleep 0.2; done
    if kill -0 "$server" 2>/dev/null; then echo "$name: не остановился по SIGTERM за 10 с"; kill -KILL "$server"; else echo "$name: статья $id, остановлен по SIGTERM"; fi
}
serve puma SOLID_QUEUE_IN_PUMA=1
serve jemalloc SOLID_QUEUE_IN_PUMA=1 LD_PRELOAD=/usr/lib/libjemalloc.so.2
python3 -I - "$OUT" <<'P'
import collections, glob, os, re, sys
text = open("kernel/src/user/syscall.rs").read()
kernel = {n.lower() for n in re.findall(r"SYS_(\w+)(?: if [^=]*)? (?:=>|\|)", text)}
text = open("manifest/src/profile.rs").read()
def listed(name):
    m = re.search(rf"pub const {name}: &\[&str\] = &\[(.*?)\];", text, re.S)
    return set(re.findall(r'"(\w+)"', m[1])) if m else set()
for f in sorted(glob.glob(sys.argv[1] + "/trace-*.txt")):
    calls = collections.Counter(m[1] for l in open(f, errors="replace") if (m := re.match(r"\d+ +[\d.]+ (\w+)\(", l)))
    print(f"\n{os.path.basename(f)}: различных {len(calls)}, всего {sum(calls.values())}")
    print("  нет в ядре:", *(f"{n}×{calls[n]}" for n in sorted(set(calls) - kernel)))
    print("  вне профиля ruby:", *(f"{n}×{calls[n]}" for n in sorted(set(calls) & kernel - listed("RUBY"))))
    print("  частые:", *(f"{n}×{c}" for n, c in calls.most_common(12)))
P
