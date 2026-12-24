#!/usr/bin/env bash
# Трасса FrankenPHP (strace) в его rootfs: userland/php/check.php, WordPress
# обычным режимом, Laravel с Octane в режиме worker, бесконечный цикл до
# max_execution_time. Каких вызовов нет в ядре и в профилях.
#   STRACE   путь к strace, OUT — каталог (~/.cache/wsos/frankenphp-trace)
#   PROFILE  с чем сравнивать — списки из profile.rs через пробел
set -euo pipefail
cd "$(dirname "$0")/.."
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
STRACE=$(command -v "${STRACE:-strace}") || { echo "нет strace (STRACE=путь)" >&2; exit 3; }
OUT=${OUT:-$cache/frankenphp-trace}
mkdir -p "$OUT"
rm -f "$OUT"/*.txt
apps="$(tools/php/wordpress.sh "$OUT/wordpress") $(tools/frankenphp/laravel.sh "$OUT/laravel")"
rootfs=$(PHP_APP=$apps ROOTFS=$OUT/rootfs tools/frankenphp-rootfs.sh)
mkdir -p "$rootfs"/{data/uploads,data/laravel,dev,proc}
# Как tools/php-trace.sh: chroot без прав root, /dev и /proc — хоста.
inside() {
    exec unshare -rmpf --kill-child bash -c 'mount --rbind /dev "$1/dev"; mount --rbind /proc "$1/proc"; shift; exec "$@"' _ "$rootfs" "$@"
}
traced() { # ИМЯ ПЕРЕМЕННЫЕ… -- АРГУМЕНТЫ…
    local name=$1 vars=(PATH=/bin HOME=/tmp OPENSSL_CONF=/etc/ssl/openssl.cnf)
    shift
    while [[ $1 != -- ]]; do vars+=("$1"); shift; done
    shift
    # env вне strace: его вызовы в трассу не попадают.
    inside env -i "${vars[@]}" "$STRACE" -f -qq -o "$OUT/$name.txt" /usr/sbin/chroot "$rootfs" /bin/frankenphp "$@"
}
server=
trap 'kill -KILL $server 2>/dev/null || true' EXIT
serve() { # ИМЯ ПОРТ ПЕРЕМЕННЫЕ…
    local name=$1 port=$2
    shift 2
    traced "$name" PORT="$port" "$@" -- run --config /etc/frankenphp/Caddyfile >"$OUT/$name.log" 2>&1 &
    server=$!
    for _ in $(seq 150); do curl -sf -o /dev/null "http://127.0.0.1:$port/healthz" && return; sleep 0.2; done
    tail "$OUT/$name.log" >&2
    exit 1
}
stop() { kill -KILL "$server"; wait "$server" 2>/dev/null || true; }

(traced check -- php-cli /app/check.php) || echo "check.php: код $?"
serve wordpress 18191 SITE=/app/wordpress RULES=/etc/frankenphp/wordpress.caddy
python3 -I tools/php/site.py http://127.0.0.1:18191
curl -s -o /dev/null -Z --max-time 60 "http://127.0.0.1:18191/?x=[1-20]"
stop

laravel=(SITE=/app/laravel/public RULES=/etc/frankenphp/laravel.caddy APP_ENV=production APP_DEBUG=false
    "APP_KEY=base64:$(head -c 32 /dev/urandom | base64)" LARAVEL_STORAGE_PATH=/data/laravel/storage
    CODE=/app:/tmp/views VIEW_COMPILED_PATH=/tmp/views DB_CONNECTION=sqlite DB_DATABASE=/data/laravel/app.sqlite
    LOG_CHANNEL=stderr)
mkdir -p "$rootfs"/data/laravel/storage/{app,logs,framework/{cache/data,sessions,views}}
: >"$rootfs/data/laravel/app.sqlite"
(traced migrate "${laravel[@]}" -- php-cli /app/laravel/artisan migrate --force)
serve laravel 18192 "${laravel[@]}"
python3 -I tools/frankenphp/site.py http://127.0.0.1:18192
start=$(date +%s)
code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 90 http://127.0.0.1:18192/spin || true)
echo "/spin: код $code за $(($(date +%s) - start)) с"
curl -sf -o /dev/null http://127.0.0.1:18192/up && echo "после /spin сервер отвечает"
stop

python3 -I - "$OUT" ${PROFILE:-GO PHP} <<'P'
import collections, glob, os, re, sys
out, names = sys.argv[1], sys.argv[2:]
text = open("kernel/src/user/syscall.rs").read()
kernel = {n.lower() for n in re.findall(r"SYS_(\w+)(?: if [^=]*)? (?:=>|\|)", text)}
text = open("manifest/src/profile.rs").read()
def listed(name):
    m = re.search(rf"pub const {name}: &\[&str\] = &\[(.*?)\];", text, re.S)
    return set(re.findall(r'"(\w+)"', m[1])) if m else sys.exit(f"нет списка {name}")
known = set().union(*map(listed, names))
total = set()
for f in sorted(glob.glob(out + "/*.txt")):
    calls, detail = collections.Counter(), collections.Counter()
    for l in open(f, errors="replace"):
        if not (m := re.match(r"\d+ +(\w+)\(", l)):
            continue
        n = m[1]
        calls[n] += 1
        if n in ("clone", "clone3", "fork", "vfork"):
            detail[n + (" поток" if "CLONE_THREAD" in l else " ПРОЦЕСС")] += 1
        if n in ("mmap", "mprotect") and "PROT_EXEC" in l:
            detail[n + " PROT_EXEC"] += 1
        if n == "mmap" and "MAP_SHARED" in l:
            detail["MAP_SHARED"] += 1
        if n == "timer_create":
            detail[re.sub(r"0x\w+|\d{3,}", "N", l.split("timer_create")[1].strip())[:150]] += 1
        if n == "socket":
            detail["socket " + l.split("(")[1].split(")")[0]] += 1
        if n in ("prctl", "fcntl"):
            detail[n + " " + (re.search(r"\b(PR_\w+|F_\w+)", l) or [0, "?"])[1]] += 1
        if n not in kernel or n not in known:
            detail[f"{n}: {l.split('=')[-1].strip()[:30]}"] += 0
    # Запуск самой программы и chroot перед ней.
    for n in ("execve", "chroot"):
        if calls[n] <= 2:
            del calls[n]
    total |= set(calls)
    print(f"\n{os.path.basename(f)}: различных {len(calls)}, всего {sum(calls.values())}")
    print("  нет в ядре:", *(f"{n}×{calls[n]}" for n in sorted(set(calls) - kernel)))
    print(f"  вне {'+'.join(names)}:", *(f"{n}×{calls[n]}" for n in sorted(set(calls) - known)))
    print("  подробности:", dict(+detail))
print(f"\nвсего различных {len(total)}:", *sorted(total))
P
