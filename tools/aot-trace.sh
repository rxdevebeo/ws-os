#!/usr/bin/env bash
# Трассы (strace) сервисов на Java (GraalVM native-image, tools/java/app.sh) и
# C# (NativeAOT, tools/dotnet/app.sh): какие вызовы делает программа, чего из
# них нет в ядре и в профиле native. Обе программы статические, запускаются
# прямо на хосте.
#   STRACE   путь к strace, OUT — каталог (по умолчанию out/aot-trace)
#   PROFILE  с каким профилем сравнивать (имя списка в profile.rs, NATIVE)
set -euo pipefail
cd "$(dirname "$0")/.."
STRACE=$(command -v "${STRACE:-strace}") || { echo "нет strace (STRACE=путь)" >&2; exit 3; }
OUT=${OUT:-out/aot-trace}
PROFILE=${PROFILE:-NATIVE}
java=$(tools/java/app.sh)
dotnet=$(tools/dotnet/app.sh)
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
# Базы — не на /mnt/*: там нет нужных SQLite блокировок.
tmp=$(mktemp -d)
TRACER=
cleanup() {
    if [[ -n $TRACER ]]; then pkill -KILL -P "$TRACER" 2>/dev/null || true; fi
    rm -rf -- "$tmp"
}
trap cleanup EXIT

# Тихие вызовы профиля strace подменяет на ENOSYS, как ядро: трасса — та,
# что будет на WS-OS (запасные пути среды выполнения), а не на Linux.
quiet=$(python3 -I - "$PROFILE" <<'P'
import re, sys
m = re.search(rf"pub const {sys.argv[1]}_QUIET: &\[&str\] = &\[(.*?)\];", open("manifest/src/profile.rs").read(), re.S)
print(",".join(re.findall(r'"(\w+)"', m[1])))
P
)
# traced ИМЯ ПРОГРАММА — окружение из env_args; env снаружи strace.
traced() {
    env -i "${env_args[@]}" "$STRACE" -f -qq -e inject="$quiet":error=ENOSYS -o "$OUT/$1.txt" "$2" \
        >"$OUT/$1.log" 2>&1 &
    TRACER=$!
}
# SIGTERM программе под strace, не самому strace. Java, как и JVM, после
# остановки завершается этим сигналом: код 143.
stop() {
    local code=0
    pkill -TERM -P "$TRACER"
    wait "$TRACER" || code=$?
    ((code == 0 || code == 143)) || { echo "программа завершилась с кодом $code" >&2; exit 1; }
    TRACER=
}
ready() {
    for _ in $(seq 100); do curl -sf -o /dev/null --max-time 2 "$1" && return 0; sleep 0.2; done
    echo "нет ответа $1" >&2; tail -n 5 "$OUT"/*.log >&2; exit 1
}
# exercise ИМЯ ПРОГРАММА ПОРТ ОТВЕТ_EXEC [ПЕРЕМЕННАЯ=ЗНАЧЕНИЕ…] — запросы как
# в tools/test-aot.sh; окружение — как в manifests/aot.toml.
exercise() {
    local url=http://127.0.0.1:$3
    mkdir -p "$tmp/$1"
    env_args=(-C "$tmp/$1" PORT="$3" DB_PATH="$tmp/$1/notes.db" DATA_DIR="$tmp/$1" "${@:5}")
    traced "$1" "$2"
    ready "$url/healthz"
    for i in $(seq 20); do curl -sf -o /dev/null -d "заметка $i" "$url/notes"; done
    curl -sf "$url/notes" | python3 -I -c 'import json, sys; n = json.load(sys.stdin); assert len(n) == 20 and n[0]["text"] == "заметка 20"'
    [[ $(curl -sf "$url/file?size=3000000") == 3000000 ]]
    [[ $(curl -sf "$url/sleep?ms=200") == slept ]]
    curl -sf -o /dev/null -Z "$url/cpu?[1-4]"
    [[ -z $4 || $(curl -sf "$url/exec") == "$4" ]]
    [[ $(curl -sf "$url/spawn") == refused ]]
    stop
    grep -q "остановлен" "$OUT/$1.log" || { echo "$1: нет мягкой остановки" >&2; exit 1; }
    echo "ok   $1: запросы прошли, SIGTERM остановил"
}
exercise java "$java" 18320 ""
# Слежение за appsettings.json — inotify, под native его нет.
exercise dotnet "$dotnet" 18321 allowed DOTNET_hostBuilder__reloadConfigOnChange=false

python3 -I - "$PROFILE" "$OUT" <<'P'
import collections, os, re, sys
name, out = sys.argv[1:]
src = open("kernel/src/user/syscall.rs").read()
kernel = {n.lower() for n in re.findall(r"SYS_(\w+)\s*(?:=>|\|)", src)}
text = open("manifest/src/profile.rs").read()
def listed(n):
    m = re.search(rf"pub const {n}: &\[&str\] = &\[(.*?)\];", text, re.S)
    return set(re.findall(r'"(\w+)"', m[1])) if m else sys.exit(f"нет списка {n}")
quiet = listed(name + "_QUIET")
for f in ("java", "dotnet"):
    calls, detail = collections.Counter(), collections.Counter()
    for line in open(f"{out}/{f}.txt", errors="replace"):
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
        if n == "rt_sigaction" and (m := re.search(r"rt_sigaction\((SIG\w+), \{sa_handler=0x", line)):
            detail["обработчик " + m[1]] += 1
        if "--- SIG" in line:
            detail["сигнал " + line.split("--- ")[1].split()[0]] += 1
    calls.pop("execve", None)
    print(f"\n{f}: различных {len(calls)}, всего {sum(calls.values())}")
    print("  вызовы:", *sorted(calls))
    print("  нет в ядре:", *(sorted(set(calls) - kernel) or ["—"]))
    print(f"  вне профиля {name.lower()}:", *(sorted(set(calls) - listed(name) - quiet) or ["—"]))
    print(f"  тихий ENOSYS:", *(sorted(set(calls) & quiet) or ["—"]))
    print("  подробности:", dict(sorted(detail.items())))
P
