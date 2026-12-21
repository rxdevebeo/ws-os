#!/usr/bin/env bash
# Трасса Node.js (strace) на userland/node/check.mjs: какие вызовы делает
# среда, чего из них нет в ядре и в профиле node.
#   STRACE  путь к strace, OUT — каталог (по умолчанию out/node-trace)
set -euo pipefail
cd "$(dirname "$0")/.."
root=${XDG_CACHE_HOME:-$HOME/.cache}/wsos/dl-node/root
musl=${XDG_CACHE_HOME:-$HOME/.cache}/wsos/dl-musl/root
[[ -x $root/usr/bin/node ]] || { echo "нет Node.js (tools/fetch-node.sh)" >&2; exit 3; }
STRACE=${STRACE:-strace}
OUT=${OUT:-out/node-trace}
mkdir -p "$OUT"
rm -rf "$OUT/app"
cp -r userland/node "$OUT/app"
tools/node/cert.sh "$OUT/app/tls"
ICU_DATA=$(dirname "$(find "$root/usr/share/icu" -name '*.dat')") CHECK_HOST=1 \
    "$STRACE" -f -qq -o "$OUT/trace.txt" "$musl/lib/ld-musl-x86_64.so.1" --library-path "$root/usr/lib:$musl/usr/lib:$musl/lib" \
    "$root/usr/bin/node" --no-warnings "$OUT/app/check.mjs"
python3 -I - "$OUT/trace.txt" <<'P'
import collections, re, sys
calls = collections.Counter(m[1] for l in open(sys.argv[1]) if (m := re.match(r"\d+ +(\w+)\(", l)))
kernel = {n.lower() for n in re.findall(r"SYS_(\w+) =>", open("kernel/src/user/syscall.rs").read())}
kernel |= {n.lower() for n in re.findall(r"SYS_(\w+) \|", open("kernel/src/user/syscall.rs").read())}
text = open("manifest/src/profile.rs").read()
listed = lambda name: set(re.findall(r'"(\w+)"', re.search(rf"pub const {name}: &\[&str\] = &\[(.*?)\];", text, re.S)[1]))
print(f"различных {len(calls)}, всего {sum(calls.values())}")
print("нет в ядре:", *sorted(set(calls) - kernel))
print("вне профиля node:", *sorted(set(calls) - listed("NODE")))
print("из них с тихим отказом:", *sorted(set(calls) & listed("NODE_QUIET")))
P
