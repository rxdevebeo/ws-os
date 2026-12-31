#!/usr/bin/env bash
# Этап 12: Python на WS-OS в QEMU, профиль python (manifest/src/profile.rs).
#   1. manifests/python.toml: задание check (userland/python/check.py —
#      потоки, sqlite3 с блокировками, asyncio, uvloop, отказ в создании
#      процессов, SQLAlchemy, pydantic, cryptography, bcrypt, argon2, JWT);
#      затем FastAPI на uvicorn (uvloop, httptools) в двух экземплярах,
#      запечатанный: JSON, SQLite, хеш, загрузка multipart, параллельные
#      запросы, распределение по экземплярам.
#   2. manifests/python-django.toml: том /data, миграция Django заданием
#      before, Django на uvicorn (asyncio, h11), статика whitenoise; сброс
#      машины, вторая загрузка с тем же диском — данные на месте, миграций
#      нет.
# В обоих: ни одного вызова вне профиля, тихий ENOSYS
# (user_syscall_quiet) — без строк в логе.
# Нужны /usr/bin/python3.12 и окружение ~/.cache/wsos/pylibs/venv
# (tools/pylibs-trace.sh); без них тест пропускается.
#   ONLY=api|django — одна часть (при отладке).
set -euo pipefail
cd "$(dirname "$0")/.."
rootfs=$(tools/py-rootfs.sh) || { [[ $? == 3 ]] && { echo "skip python: нет интерпретатора или окружения"; exit 0; }; exit 1; }
source tools/qemu-server.sh
# Python без KVM (TCG) стартует десятки секунд: импорт FastAPI и pydantic.
export ROOTFS=$rootfs MEMORY=2G CPU=max TIMEOUT=600 APP_PORT=3000
app=http://127.0.0.1:$((HOST_PORT + 2))
# wait_http ПУТЬ СЕКУНДЫ — ждать ответа 200 программы.
wait_http() {
    for ((i = 0; i < $2; i++)); do
        curl -sf -o /dev/null --max-time 10 "$app$1" && return 0
        grep -aq "exited with code [1-9]\|killed\|outside profile" "$log" && return 1
        sleep 1
    done
    return 1
}
# Лог без \r; вызовы вне профиля и отказ fork в логе — ошибка.
clean_log() {
    tr -d '\r' <"$log" | grep -a "outside profile\|fork) is not supported\|EXCEPTION\|panic" && fail "в логе: вызов вне профиля, fork или ошибка ядра"
    return 0
}

if [[ -z ${ONLY:-} || $ONLY == api ]]; then
MANIFEST=manifests/python.toml start_server python
wait_log "job check: exited with code" 600 || fail "задание check не завершилось: $(tr -d '\r' <"$log" | grep -a 'check\[' | tail -4)"
tr -d '\r' <"$log" | grep -a "check\[[0-9]*\]: FAIL" && fail "check.py: проверки не прошли"
log_has "job check: exited with code 0" || fail "check.py: $(tr -d '\r' <"$log" | grep -a 'check\[' | tail -4)"
checks=$(tr -d '\r' <"$log" | grep -ac "check\[[0-9]*\]: ok ")
((checks >= 15)) || fail "check.py: $checks проверок из 15"
# Код — только из файлов выпуска; свой создаёт лишь программа с jit = true.
log_has "ok new code: memory refused, written file refused" || fail "Python запустил свой код: $(tr -d '\r' <"$log" | grep -a 'ok new code')"
log_has "ok callbacks: refused" || fail "обратный вызов ctypes: $(tr -d '\r' <"$log" | grep -a 'ok callbacks')"
log_has "executable memory only from files of the release" || fail "отказ в исполняемой памяти не назван"
log_has "jit\[[0-9]*\]: executable memory ok" || fail "jit = true не действует: $(tr -d '\r' <"$log" | grep -a 'jit\[' | tail -3)"
# Байт-код рядом с файлами выпуска ядро приняло бы за взлом.
log_has "ok pause: dont_write_bytecode=True" || fail "Python пишет __pycache__: $(tr -d '\r' <"$log" | grep -a 'ok pause')"
env_line=$(tr -d '\r' <"$log" | grep -ao '"version": "[^"]*"' | head -1)
procs=$(tr -d '\r' <"$log" | grep -ao "check\[[0-9]*\]: ok no-processes: .*" | head -1)
echo "ok   python check.py: $checks проверок ($env_line); ${procs#*: ok }"

wait_http /healthz 600 || fail "api не отвечает: $(tr -d '\r' <"$log" | grep -a 'api\.\|Error' | tail -6)"
wait_log "api.1\[[0-9]*\]: listening: sealed" 120 || true
start=$(date +%s%N)
body=$(curl -sS --max-time 30 "$app/") || fail "GET /"
first_ms=$((($(date +%s%N) - start) / 1000000))
[[ $body == *'"hello":"python on wsos"'* ]] || fail "GET /: $body"
body=$(curl -sS --max-time 30 -H 'Content-Type: application/json' -d '{"name":"a","qty":21}' "$app/items") || fail "POST /items"
[[ $body == '{"name":"a","total":42}' ]] || fail "POST /items: $body"
code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 30 -H 'Content-Type: application/json' -d '{"name":"a","qty":"x"}' "$app/items") || fail "POST /items (неверный)"
[[ $code == 422 ]] || fail "pydantic: ответ $code вместо 422"
for _ in 1 2 3; do body=$(curl -sS --max-time 30 -X POST "$app/hit") || fail "POST /hit"; done
[[ $body == *'"hits":'* ]] || fail "POST /hit: $body"
want=$(head -c 1000000 /dev/zero | tr '\0' x | sha256sum | cut -d' ' -f1)
body=$(curl -sS --max-time 60 "$app/hash/1000000") || fail "GET /hash"
[[ $body == *"$want"* ]] || fail "GET /hash: $body"
up=$(mktemp)
head -c 1048576 /dev/urandom >"$up"
body=$(curl -sS --max-time 120 -F "file=@$up" "$app/upload") || fail "POST /upload"
[[ $body == *"\"size\":1048576"*"$(sha256sum "$up" | cut -d' ' -f1)"* ]] || fail "POST /upload: $body"
rm -f "$up"
# Параллельные запросы и распределение по экземплярам.
seen=$(mktemp)
for i in $(seq 1 16); do curl -sS --max-time 60 "$app/" >>"$seen" 2>&1 & done
wait_jobs=0
for job in $(jobs -p); do [[ $job == "$qemu" ]] && continue; wait "$job" || wait_jobs=$((wait_jobs + 1)); done
((wait_jobs == 0)) || fail "параллельные запросы: $wait_jobs ошибок"
instances=$(grep -o '"instance":"[0-9]*"' "$seen" | sort -u | tr '\n' ' ')
rm -f "$seen"
[[ $instances == *'"0"'* && $instances == *'"1"'* ]] || fail "запросы не распределены по экземплярам: $instances"
start=$(date +%s%N)
for _ in $(seq 1 50); do curl -sS -o /dev/null --max-time 30 "$app/" || fail "50 запросов подряд"; done
rps=$((50 * 1000000000 / ($(date +%s%N) - start)))
quiet=$(metric user_syscall_quiet)
denied=$(metric user_syscall_denied)
((denied == 0)) || fail "user_syscall_denied = $denied"
((quiet > 0)) || fail "тихих отказов нет: io_uring uvloop и попытки создать процесс должны были быть"
sealed=$(tr -d '\r' <"$log" | grep -ac "api\.[01]\[[0-9]*\]: listening: sealed" || true)
((sealed == 2)) || fail "запечатано экземпляров: $sealed из 2"
clean_log
unsupported=$(tr -d '\r' <"$log" | grep -ao "unsupported syscall [0-9]* ([a-z0-9_]*)" | sort -u | tr '\n' ' ' || true)
echo "ok   python FastAPI (uvloop, httptools): 2 экземпляра запечатаны, JSON и 422, SQLite, хеш 1 МБ, загрузка 1 МиБ, 16 параллельно (экземпляры $instances), ~$rps запросов/с подряд в TCG, первый ответ $first_ms мс; тихих ENOSYS $quiet, вне профиля 0${unsupported:+; неподдержанные: $unsupported}"
kill $qemu; wait $qemu 2>/dev/null || true
fi

if [[ -z ${ONLY:-} || $ONLY == django ]]; then
data=out/test-python-data.img
rm -f "$data"
mkdir -p out
truncate -s 256M "$data"
export DATA_DISK=$data MANIFEST=manifests/python-django.toml
start_server python-django
wait_log "job migrate: exited with code" 600 || fail "миграция не завершилась: $(tr -d '\r' <"$log" | grep -a 'migrate\[' | tail -4)"
log_has "job migrate: exited with code 0" || fail "миграция: $(tr -d '\r' <"$log" | grep -a 'migrate\[' | tail -6)"
grep -aq "migrate\[[0-9]*\]: .*Applying notes.0001_initial... OK" <<<"$(tr -d '\r' <"$log")" || fail "миграция notes не применена"
wait_http / 600 || fail "Django не отвечает: $(tr -d '\r' <"$log" | grep -a 'web\[\|Error' | tail -6)"
body=$(curl -sS --max-time 30 "$app/") || fail "GET /"
[[ $body == *'"hello": "django on wsos"'* ]] || fail "GET /: $body"
body=$(curl -sS --max-time 30 -d '{"text":"before reset"}' "$app/notes") || fail "POST /notes"
[[ $body == '{"notes": ["created by migration", "before reset"]}' ]] || fail "POST /notes: $body"
body=$(curl -sS --max-time 30 "$app/static/notes/hello.txt") || fail "статика"
[[ $body == "static file collected at build time" ]] || fail "статика: $body"
denied=$(metric user_syscall_denied)
((denied == 0)) || fail "user_syscall_denied = $denied"
clean_log
# Сброс машины и вторая загрузка с тем же томом: запись подтверждена
# (COMMIT с fsync), миграций больше нет.
kill -9 $qemu; wait $qemu 2>/dev/null || true
cp "$log" "$log.boot1"
start_server python-django out/test-python-django.img
wait_log "job migrate: exited with code" 600 || fail "миграция после сброса не завершилась"
log_has "job migrate: exited with code 0" || fail "миграция после сброса: $(tr -d '\r' <"$log" | grep -a 'migrate\[' | tail -6)"
grep -aq "migrate\[[0-9]*\]: .*No migrations to apply" <<<"$(tr -d '\r' <"$log")" || fail "после сброса миграции применились заново"
wait_http / 600 || fail "Django после сброса не отвечает"
body=$(curl -sS --max-time 30 "$app/notes") || fail "GET /notes"
[[ $body == '{"notes": ["created by migration", "before reset"]}' ]] || fail "после сброса: $body"
clean_log
echo "ok   python Django (asyncio, h11): миграция заданием before на томе, ORM, статика whitenoise; после сброса машины данные на месте, миграций нет"
kill $qemu; wait $qemu 2>/dev/null || true
fi
