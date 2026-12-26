#!/usr/bin/env bash
# Трассы (strace) для профиля native: сервис на axum с SQLite
# (userland/native, статический) и Vaultwarden из Alpine (динамический). Какие
# вызовы делает программа, чего из них нет в ядре и в профиле. Нужен
# tools/fetch-native.sh, для Vaultwarden — ещё tools/fetch-musl.sh и
# tools/fetch-node.sh (OpenSSL).
#   STRACE   путь к strace, OUT — каталог (по умолчанию out/native-trace)
#   PROFILE  с каким профилем сравнивать (имя списка в profile.rs, NATIVE)
set -euo pipefail
cd "$(dirname "$0")/.."
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
dl=$cache/dl-native
[[ -x $dl/bin/musl-gcc ]] || { echo "нет musl-gcc (tools/fetch-native.sh)" >&2; exit 3; }
STRACE=${STRACE:-strace}
command -v "$STRACE" >/dev/null || { echo "нет strace (STRACE=путь)" >&2; exit 3; }
OUT=${OUT:-out/native-trace}
PROFILE=${PROFILE:-NATIVE}
target=${WSOS_TARGET_DIR:-$cache/target}/native
(cd userland/native && CARGO_TARGET_DIR=$target CC_x86_64_unknown_linux_musl=$dl/bin/musl-gcc \
    cargo build --quiet --locked --release --target x86_64-unknown-linux-musl)
demo=$target/x86_64-unknown-linux-musl/release/wsos-native-demo
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
# Базы — не на /mnt/*: там нет нужных SQLite блокировок и mmap.
tmp=$(mktemp -d)
TRACER=
cleanup() {
    if [[ -n $TRACER ]]; then pkill -KILL -P "$TRACER" 2>/dev/null || true; fi
    rm -rf -- "$tmp"
}
trap cleanup EXIT

# traced ИМЯ ПРОГРАММА АРГУМЕНТЫ... — окружение и каталог — из env_args. env стоит
# снаружи strace: под ним его собственные вызовы (glibc) попали бы в трассу.
STRACE=$(command -v "$STRACE")
traced() { env "${env_args[@]}" "$STRACE" -f -qq -o "$OUT/$1.txt" "${@:2}" >"$OUT/$1.log" 2>&1 & TRACER=$!; }
# SIGTERM программе под strace, не самому strace.
stop() {
    pkill -TERM -P "$TRACER"
    wait "$TRACER" || { echo "программа завершилась с кодом $?" >&2; exit 1; }
    TRACER=
}
ready() {
    for _ in $(seq 100); do curl -sf -o /dev/null --max-time 2 "$1" && return 0; sleep 0.2; done
    echo "нет ответа $1" >&2; tail -5 "$OUT"/*.log >&2; exit 1
}

url=http://127.0.0.1:18300
mkdir -p "$tmp/demo"
env_args=(PORT=18300 DB_PATH="$tmp/demo/notes.db" DATA_DIR="$tmp/demo")
traced demo "$demo"
ready "$url/healthz"
for i in $(seq 20); do curl -sf -o /dev/null -d "заметка $i" "$url/notes"; done
curl -sf "$url/notes" | python3 -I -c 'import json, sys; assert len(json.load(sys.stdin)) == 20'
[[ $(curl -sf "$url/file?size=3000000") == 3000000 ]]
[[ $(curl -sf "$url/sleep?ms=200") == slept ]]
curl -sf -o /dev/null -Z "$url/cpu?[1-4]"
[[ $(curl -sf "$url/exec") == allowed ]]
stop
echo "ok   demo: запросы прошли, SIGTERM остановил"

root=$dl/root musl=$cache/dl-musl/root node=$cache/dl-node/root
if [[ -x $root/usr/bin/vaultwarden && -d $musl && -d $node ]]; then
    url=http://127.0.0.1:18301
    mkdir -p "$tmp/vw"
    # Одноразовый токен: сервер живёт секунды и слушает только петлю.
    token=$(head -c 24 /dev/urandom | base64)
    # Каталог запуска — временный: Vaultwarden читает .env из текущего.
    env_args=(-i -C "$tmp/vw" HOME="$tmp/vw" DATA_FOLDER="$tmp/vw" ROCKET_ADDRESS=127.0.0.1 ROCKET_PORT=18301
        WEB_VAULT_ENABLED=false I_REALLY_WANT_VOLATILE_STORAGE=true ADMIN_TOKEN="$token" DOMAIN="$url")
    traced vaultwarden "$musl/lib/ld-musl-x86_64.so.1" --library-path "$root/usr/lib:$node/usr/lib:$musl/usr/lib:$musl/lib" \
        "$root/usr/bin/vaultwarden"
    ready "$url/alive"
    curl -sf -o /dev/null "$url/api/config"
    curl -sf -o /dev/null -c "$tmp/cookie" --data-urlencode "token=$token" "$url/admin"
    curl -sf -o /dev/null -b "$tmp/cookie" -H 'Content-Type: application/json' \
        -d '{"email":"user@example.test"}' "$url/admin/invite"
    grep -q user@example.test <<<"$(curl -sf -b "$tmp/cookie" "$url/admin/users")"
    stop
    echo "ok   vaultwarden: вход, приглашение, список пользователей, SIGTERM остановил"
else
    echo "skip vaultwarden: нет файлов (fetch-native.sh, fetch-musl.sh, fetch-node.sh)"
fi

python3 -I - "$PROFILE" "$OUT" <<'P'
import collections, os, re, sys
name, out = sys.argv[1:]
src = open("kernel/src/user/syscall.rs").read()
kernel = {n.lower() for n in re.findall(r"SYS_(\w+)\s*(?:=>|\|)", src)}
text = open("manifest/src/profile.rs").read()
def listed(n):
    m = re.search(rf"pub const {n}: &\[&str\] = &\[(.*?)\];", text, re.S)
    return set(re.findall(r'"(\w+)"', m[1])) if m else sys.exit(f"нет списка {n}")
for f in ("demo", "vaultwarden"):
    path = f"{out}/{f}.txt"
    if not os.path.exists(path):
        continue
    calls, detail = collections.Counter(), collections.Counter()
    for line in open(path, errors="replace"):
        if not (m := re.match(r"\d+ +(\w+)\(", line)):
            continue
        n = m[1]
        calls[n] += 1
        if n == "fcntl" and (m := re.search(r"fcntl\(\d+, (\w+)", line)):
            detail["fcntl " + m[1]] += 1
        if n == "socket":
            detail["socket " + line.split("(")[1].split(",")[0]] += 1
        if n in ("clone", "clone3", "fork", "vfork"):
            detail[n + (" поток" if "CLONE_THREAD" in line else " ПРОЦЕСС")] += 1
        if n in ("mmap", "mprotect") and "PROT_EXEC" in line:
            detail[n + " PROT_EXEC" + (" файл" if n == "mmap" and "MAP_ANON" not in line else "")] += 1
        if n == "mmap" and "MAP_SHARED" in line:
            detail["mmap MAP_SHARED"] += 1
    calls.pop("execve", None)
    print(f"\n{f}: различных {len(calls)}, всего {sum(calls.values())}")
    print("  вызовы:", *sorted(calls))
    print("  нет в ядре:", *(sorted(set(calls) - kernel) or ["—"]))
    print(f"  вне профиля {name.lower()}:", *(sorted(set(calls) - listed(name)) or ["—"]))
    print("  подробности:", dict(detail))
P
