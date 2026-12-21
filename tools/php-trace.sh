#!/usr/bin/env bash
# Трасса PHP (strace) в его rootfs: userland/php/check.php, затем WordPress под
# `php -S` (установка, страницы, вход, загрузка картинки). Какие вызовы он
# делает, чего из них нет в ядре и в профиле php.
#   STRACE  путь к strace, OUT — каталог (по умолчанию ~/.cache/wsos/php-trace)
set -euo pipefail
cd "$(dirname "$0")/.."
STRACE=${STRACE:-strace}
OUT=${OUT:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/php-trace}
mkdir -p "$OUT"
PHP_APP=$(tools/php/wordpress.sh "$OUT/wordpress")
rootfs=$(PHP_APP=$PHP_APP ROOTFS=$OUT/rootfs tools/php-rootfs.sh)
mkdir -p "$rootfs/data/uploads" "$rootfs/dev" "$rootfs/proc"
port=18190
# Свои пространства имён: chroot без прав root, /dev и /proc — хоста; PHP
# умирает вместе с unshare.
inside() { exec unshare -rmpf --kill-child bash -c 'mount --rbind /dev "$1/dev"; mount --rbind /proc "$1/proc"; shift; exec "$@"' _ "$rootfs" "$@"; }
(inside "$STRACE" -f -qq -o "$OUT/trace-check.txt" chroot "$rootfs" /bin/php /app/check.php)
inside "$STRACE" -f -qq -o "$OUT/trace-wordpress.txt" chroot "$rootfs" /bin/php -d max_execution_time=30 \
    -S "127.0.0.1:$port" -t /app/wordpress /app/wordpress/router.php 2>"$OUT/server.log" &
server=$!
trap 'kill -KILL $server 2>/dev/null || true' EXIT
for _ in $(seq 50); do curl -sf -o /dev/null "http://127.0.0.1:$port/healthz" && break; sleep 0.2; done
python3 -I tools/php/site.py "http://127.0.0.1:$port"
kill -KILL "$server" # unshare --fork не слушает SIGTERM
sleep 1
python3 -I - "$OUT" <<'P'
import collections, glob, re, sys
calls = collections.Counter(m[1] for f in glob.glob(sys.argv[1] + "/trace-*.txt") for l in open(f, errors="replace") if (m := re.match(r"\d+ +(\w+)\(", l)))
text = open("kernel/src/user/syscall.rs").read()
kernel = {n.lower() for n in re.findall(r"SYS_(\w+)(?: if [^=]*)? (?:=>|\|)", text)}
text = open("manifest/src/profile.rs").read()
def listed(name):
    m = re.search(rf"pub const {name}: &\[&str\] = &\[(.*?)\];", text, re.S)
    return set(re.findall(r'"(\w+)"', m[1])) if m else set()
print(f"различных {len(calls)}, всего {sum(calls.values())}:", *sorted(calls))
print("нет в ядре:", *sorted(set(calls) - kernel))
print("вне профиля php:", *sorted(set(calls) - listed("PHP")))
print("из них с тихим отказом:", *sorted(set(calls) & listed("PHP_QUIET")))
P
