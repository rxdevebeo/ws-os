#!/usr/bin/env bash
# wsos try в QEMU: пустой каталог → пустая машина → выпуск с примером → ответ.
#   - образ без программ: приложение приходит только выпуском;
#   - пример остаётся в каталоге, второй запуск берёт его, а не создаёт заново;
#   - --once останавливает машину; выпуск, который не запустился, — код 1.
# Порты хоста — со сдвигом PORT_OFFSET (по умолчанию 24000).
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/log.sh
repo=$PWD
off=${PORT_OFFSET:-24000}
work=${XDG_CACHE_HOME:-$HOME/.cache}/wsos/test-try
log=$repo/out/test-try.log
mkdir -p out
rm -rf "$work"
mkdir -p "$work"
cd "$work"
fail() {
    echo "FAIL try: $*, лог: $log"
    tail -15 "$log"
    exit 1
}
start=$SECONDS
"$repo/tools/wsos" try --once --port-offset "$off" >"$log" 2>&1 || fail "код $?"
log_has "http://127.0.0.1:$((3000 + off))/ answered" || fail "нет ответа"
log_has "wsos dev --manifest wsos.toml" || fail "не сказано, что дальше"
console=wsos-try/.wsos/try/console.log
grep -aq "manifest: 0 programs, 0 jobs" "$console" || fail "образ не пустой"
[[ -f wsos-try/server.js && -f wsos-try/wsos.toml ]] || fail "примера нет"
! pgrep -f "hostfwd=tcp:127.0.0.1:$((22 + off))-" >/dev/null || fail "машина осталась работать"
echo "ok   try: от пустого каталога до ответа — $((SECONDS - start)) с, машина остановлена"

printf 'process.exit(1);\n' >wsos-try/server.js
if WSOS_DEV_CONSOLE_TIMEOUT=${BAD_LIMIT:-90} "$repo/tools/wsos" try --once --port-offset "$off" >"$log" 2>&1; then
    fail "программа падает, а код 0"
fi
[[ $(cat wsos-try/server.js) == "process.exit(1);" ]] || fail "код проекта изменён"
! grep -q "answered" "$log" || fail "ответ упавшей программы"
! pgrep -f "hostfwd=tcp:127.0.0.1:$((22 + off))-" >/dev/null || fail "машина осталась работать после ошибки"
cd "$repo"
rm -rf "$work"
echo "ok   try: сломанное приложение — код 1, код проекта цел"
echo "ok   try"
