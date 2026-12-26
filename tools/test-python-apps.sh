#!/usr/bin/env bash
# Этап 12: настоящие веб-проекты на Python в QEMU с профилем python, без
# правок их кода (сборка — tools/py-realapps.sh, нужна сеть при первом
# запуске).
#   1. Datasette 0.65.7 (manifests/python-datasette.toml): главная, база,
#      таблица в HTML и JSON, SQL-запрос, фасеты, полнотекстовый поиск,
#      статика, выгрузка базы; процесс запечатан.
#   2. Healthchecks v5.1 (manifests/python-healthchecks.toml): миграция
#      заданием, веб на uvicorn, sendalerts и sendreports — свои процессы;
#      проверка создаётся через API, пинг её поднимает, без пингов
#      sendalerts переводит её в down; сброс машины — данные на томе.
#   3. httpbin 0.10.4 (manifests/python-httpbin.toml): Flask на сервере
#      werkzeug с потоками; эхо аргументов, JSON и форм, коды, редиректы,
#      cookies, Basic-аутентификация, сжатие gzip/deflate/brotli, поток,
#      байты, картинка, UUID, base64; процесс запечатан.
#   4. pypiserver 2.4.3 (manifests/python-pypiserver.toml): bottle на
#      wsgiref (один процесс), пакеты и htpasswd на томе /data (задание
#      seed до веба); выгрузка wheel без пароля — 401, с неверным — 403, с
#      верным — 200; индекс /simple/, скачивание с паролем и без, настоящий
#      pip download с хоста; сброс машины — пакет на месте.
# Во всех четырёх: ни одного вызова вне профиля, тихий ENOSYS
# (user_syscall_quiet) — без строк в логе.
#   ONLY=datasette|healthchecks|httpbin|pypiserver — одна часть.
set -euo pipefail
cd "$(dirname "$0")/.."
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
built=${WSOS_TARGET_DIR:-$cache/target}
[[ -x /usr/bin/python3.12 ]] || { echo "skip python-apps: нет /usr/bin/python3.12"; exit 0; }
APPS=${ONLY:-datasette healthchecks httpbin pypiserver} tools/py-realapps.sh >/dev/null
source tools/qemu-server.sh
export MEMORY=2G CPU=max TIMEOUT=600 APP_PORT=3000
app=http://127.0.0.1:$((HOST_PORT + 2))
wait_log() {
    for ((i = 0; i < $2; i++)); do
        grep -aq "$1" "$log" && return 0
        grep -aq "exited with code [1-9]\|killed\|outside profile" "$log" && return 1
        sleep 1
    done
    return 1
}
wait_http() {
    for ((i = 0; i < $2; i++)); do
        curl -sf -o /dev/null --max-time 10 "$app$1" && return 0
        sleep 1
    done
    return 1
}
# get ПУТЬ ОЖИДАЕМАЯ_ПОДСТРОКА — ответ 200 с подстрокой.
get() {
    local body
    body=$(curl -sS --fail-with-body --max-time 120 "$app$1") || fail "GET $1: $body"
    [[ $body == *"$2"* ]] || fail "GET $1: нет '$2'"
}
# Программы не падали: ни трассировок Python, ни выходов с ошибкой.
no_crashes() {
    tr -d '\r' <"$log" | grep -a "Traceback\|exited with code [1-9]" | head -5 | grep . && fail "программа упала"
    return 0
}
no_denials() {
    no_crashes
    local denied
    denied=$(metric user_syscall_denied)
    ((denied == 0)) || fail "user_syscall_denied = $denied"
    tr -d '\r' <"$log" | grep -a "outside profile\|EXCEPTION\|panic" && fail "в логе: вызов вне профиля или ошибка ядра"
    return 0
}

if [[ -z ${ONLY:-} || $ONLY == datasette ]]; then
ROOTFS=$built/rootfs-datasette MANIFEST=manifests/python-datasette.toml start_server python-datasette
wait_http / 600 || fail "Datasette не отвечает: $(tr -d '\r' <"$log" | grep -a 'datasette\[' | tail -5)"
start=$(date +%s%N)
get / "fixtures"
get /fixtures "facetable"
get /fixtures/facetable "Mission"
get /fixtures/facetable.json '"rows"'
get "/fixtures.json?sql=select+count(*)+as+n+from+facetable&_shape=array" '"n": 15'
get "/fixtures/facetable?_facet=state&_sort=pk" "CA"
get "/fixtures/searchable?_search=dog" "dog"
get /-/versions.json '"sqlite"'
get /-/static/app.css "body"
size=$(curl -sS -o /dev/null --max-time 120 -w '%{size_download}' "$app/fixtures.db")
[[ $size == $(stat -c %s "${WSOS_TARGET_DIR:-$cache/target}/realapp/app-datasette/fixtures.db") ]] || fail "выгрузка базы: $size байт"
ms=$((($(date +%s%N) - start) / 1000000))
log_has "datasette\[[0-9]*\]: listening: sealed" || fail "Datasette не запечатан"
no_denials
echo "ok   Datasette 0.65.7: 10 страниц и API (таблицы, SQL, фасеты, поиск, статика, выгрузка базы) за $ms мс в TCG; запечатан, вне профиля 0, тихих ENOSYS $(metric user_syscall_quiet)"
kill $qemu; wait $qemu 2>/dev/null || true
fi

if [[ -z ${ONLY:-} || $ONLY == healthchecks ]]; then
data=out/test-python-hc-data.img
rm -f "$data"
mkdir -p out
truncate -s 256M "$data"
export DATA_DISK=$data
key="X-Api-Key: wsos-test-api-key-0123456789abcd"
ROOTFS=$built/rootfs-healthchecks MANIFEST=manifests/python-healthchecks.toml start_server python-hc
wait_log "seed\[[0-9]*\]: seed:" 900 || fail "миграция или заполнение: $(tr -d '\r' <"$log" | grep -a 'migrate\[\|seed\[\|apps: job' | tail -6)"
log_has "job migrate: exited with code 0" || fail "миграция"
wait_log "alerts\[[0-9]*\]: sendalerts is now running" 600 || fail "sendalerts не запустился: $(tr -d '\r' <"$log" | grep -a 'alerts\[' | tail -5)"
wait_log "reports\[[0-9]*\]: sendreports is now running" 600 || fail "sendreports не запустился"
wait_http /accounts/login/ 300 || fail "веб не отвечает"
get /accounts/login/ "Log In"
css=$(curl -sS --max-time 60 "$app/accounts/login/" | grep -o '/static/CACHE/css/[^"]*' | head -1)
[[ -n $css ]] || fail "нет сжатого CSS на странице входа"
get "$css" "body"
r=$(curl -sS --max-time 120 -H "$key" -H 'Content-Type: application/json' -d '{"name":"backup","timeout":60,"grace":60}' "$app/api/v3/checks/") || fail "создание проверки: $r"
uuid=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["ping_url"].rsplit("/", 1)[1])' "$r") || fail "создание проверки: $r"
get "/ping/$uuid" "OK"
status() { curl -sS --max-time 60 -H "$key" "$app/api/v3/checks/" | python3 -c 'import json,sys; c=json.load(sys.stdin)["checks"][0]; print(c["status"], c["n_pings"])'; }
[[ $(status) == "up 1" ]] || fail "после пинга: $(status)"
# Срок 60 с и отсрочка 60 с: sendalerts переводит проверку в down.
down=""
for ((i = 0; i < 40; i++)); do
    [[ $(status) == down* ]] && { down=$((i * 10)); break; }
    sleep 10
done
[[ -n $down ]] || fail "sendalerts не перевёл проверку в down: $(status); $(tr -d '\r' <"$log" | grep -a 'alerts\[' | tail -3)"
no_denials
kill -9 $qemu; wait $qemu 2>/dev/null || true
cp "$log" "$log.boot1"
start_server python-hc out/test-python-hc.img
wait_log "job migrate: exited with code 0" 900 || fail "миграция после сброса"
wait_http /accounts/login/ 600 || fail "веб после сброса не отвечает"
[[ $(status) == "down 1" ]] || fail "после сброса: $(status)"
get "/ping/$uuid" "OK"
[[ $(status) == "up 2" ]] || fail "пинг после сброса: $(status)"
no_denials
echo "ok   Healthchecks v5.1: миграция заданием, веб (ASGI на uvicorn) запечатан, sendalerts и sendreports — свои процессы; проверка через API, пинг, down от sendalerts через ~${down} с; после сброса машины данные на месте; вне профиля 0"
kill $qemu; wait $qemu 2>/dev/null || true
fi

if [[ -z ${ONLY:-} || $ONLY == httpbin ]]; then
ROOTFS=$built/rootfs-httpbin MANIFEST=manifests/python-httpbin.toml start_server python-httpbin
wait_http /get 600 || fail "httpbin не отвечает: $(tr -d '\r' <"$log" | grep -a 'httpbin\[' | tail -5)"
start=$(date +%s%N)
get / "httpbin"
get "/get?hello=world" '"hello": "world"'
get "/get?a=1&a=2" '"a": ['
body=$(curl -sS --fail-with-body --max-time 60 -X POST -H 'Content-Type: application/json' \
    -d '{"a":1,"b":"two"}' "$app/post") || fail "POST /post JSON: $body"
[[ $body == *'"json": {'*'"a": 1'*'"b": "two"'* ]] || fail "POST /post JSON: $body"
body=$(curl -sS --fail-with-body --max-time 60 -X POST -d 'x=1&y=two' "$app/post") || fail "POST /post форма: $body"
[[ $body == *'"form": {'*'"x": "1"'*'"y": "two"'* ]] || fail "POST /post форма: $body"
code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 60 "$app/status/418") || fail "GET /status/418"
[[ $code == 418 ]] || fail "GET /status/418: $code"
for enc in gzip deflate brotli; do
    hdr=$(curl -sS -D- -o /dev/null --max-time 60 "$app/$enc") || fail "GET /$enc"
    want=$enc; [[ $enc == brotli ]] && want=br
    grep -qi "^content-encoding: $want" <<<"$hdr" || fail "GET /$enc: нет Content-Encoding $want: $(head -3 <<<"$hdr")"
done
get /headers '"Host":'
# Имя не из служебных префиксов входной точки (x-wsos-*, x-forwarded-*,
# proxy-*): такие заголовки клиента она снимает намеренно.
body=$(curl -sS --fail-with-body --max-time 60 -H 'X-Httpbin-Test: hello' "$app/headers") || fail "GET /headers"
[[ $body == *'"X-Httpbin-Test": "hello"'* ]] || fail "GET /headers: заголовок не отражён: $body"
body=$(curl -sS --fail-with-body --max-time 60 -u user:pass "$app/basic-auth/user/pass") || fail "GET /basic-auth/user/pass"
[[ $body == *'"authenticated": true'* ]] || fail "basic-auth: $body"
code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 60 "$app/basic-auth/user/pass") || fail "GET basic-auth без пароля"
[[ $code == 401 ]] || fail "basic-auth без пароля: $code вместо 401"
hdr=$(curl -sS -D- -o /dev/null --max-time 60 "$app/redirect/2") || fail "GET /redirect/2"
grep -qi '^HTTP/1.1 302' <<<"$hdr" && grep -qi '^location: /relative-redirect/1' <<<"$hdr" || fail "redirect/2: $hdr"
jar=$(mktemp)
curl -sS --max-time 60 -c "$jar" -o /dev/null "$app/cookies/set?k=v" || fail "GET /cookies/set"
body=$(curl -sS --fail-with-body --max-time 60 -b "$jar" "$app/cookies") || fail "GET /cookies"
rm -f "$jar"
[[ $body == *'"k": "v"'* ]] || fail "cookies: $body"
lines=$(curl -sS --max-time 60 "$app/stream/3" | wc -l) || fail "GET /stream/3"
[[ $lines == 3 ]] || fail "stream/3: строк $lines вместо 3"
size=$(curl -sS --max-time 60 "$app/bytes/16" | wc -c) || fail "GET /bytes/16"
[[ $size == 16 ]] || fail "bytes/16: $size байт вместо 16"
get /base64/aGVsbG8= "hello"
get "/anything/foo?y=1" '"y": "1"'
get /html "<!DOCTYPE html>"
get /encoding/utf8 "Unicode"
hdr=$(curl -sS -D- -o /dev/null --max-time 60 "$app/response-headers?X-Wsos=ok") || fail "GET /response-headers"
grep -qi '^x-wsos: ok' <<<"$hdr" || fail "response-headers: нет X-Wsos: ok"
png=$(mktemp)
info=$(curl -sS --max-time 60 -o "$png" -w '%{http_code} %{content_type}' "$app/image/png") || fail "GET /image/png"
[[ $info == "200 image/png" ]] || fail "image/png: $info"
python3 -c 'import sys; b=open(sys.argv[1],"rb").read(); assert b[:8]==b"\x89PNG\r\n\x1a\n" and len(b)>1000, len(b)' "$png" || fail "image/png: не PNG"
rm -f "$png"
uuid=$(curl -sS --fail-with-body --max-time 60 "$app/uuid") || fail "GET /uuid"
python3 -c 'import json,sys,uuid; uuid.UUID(json.loads(sys.argv[1])["uuid"])' "$uuid" || fail "uuid: $uuid"
ms=$((($(date +%s%N) - start) / 1000000))
log_has "httpbin\[[0-9]*\]: listening: sealed" || fail "httpbin не запечатан"
no_denials
echo "ok   httpbin 0.10.4: Flask на werkzeug (потоки): 22 проверки (эхо аргументов, JSON и формы, 418, gzip/deflate/brotli, заголовки, Basic-аутентификация, редирект, cookies, поток, байты, PNG, UUID, base64) за $ms мс в TCG; запечатан, вне профиля 0, тихих ENOSYS $(metric user_syscall_quiet)"
kill $qemu; wait $qemu 2>/dev/null || true
fi

if [[ -z ${ONLY:-} || $ONLY == pypiserver ]]; then
data=out/test-python-pypi-data.img
rm -f "$data"
truncate -s 256M "$data"
export DATA_DISK=$data
ROOTFS=$built/rootfs-pypiserver MANIFEST=manifests/python-pypiserver.toml start_server python-pypi
wait_log "job seed: exited with code 0" 600 || fail "seed: $(tr -d '\r' <"$log" | grep -a 'seed\[' | tail -5)"
wait_http / 300 || fail "pypiserver не отвечает: $(tr -d '\r' <"$log" | grep -a 'web\[' | tail -5)"
start=$(date +%s%N)
get / "pypiserver"
get /simple/ "Simple Index"
# Колесо для выгрузки собирается на хосте: pypiserver проверяет имя и
# отдаёт ссылку с sha256.
w=$(mktemp -d)
python3 - "$w/wsos_demo-0.1.0-py3-none-any.whl" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as z:
    z.writestr("wsos_demo/__init__.py", "__version__ = '0.1.0'\n")
    z.writestr("wsos_demo-0.1.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: wsos-demo\nVersion: 0.1.0\n")
    z.writestr("wsos_demo-0.1.0.dist-info/WHEEL", "Wheel-Version: 1.0\nGenerator: wsos\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
    z.writestr("wsos_demo-0.1.0.dist-info/RECORD", "")
PY
whl=wsos_demo-0.1.0-py3-none-any.whl
upload() {
    curl -sS -o /dev/null -w '%{http_code}' --max-time 60 "$@" -F ":action=file_upload" \
        -F "protocol_version=1" -F "name=wsos-demo" -F "version=0.1.0" \
        -F "content=@$w/$whl" "$app/"
}
code=$(upload) || fail "выгрузка без пароля: сеть"
[[ $code == 401 ]] || fail "выгрузка без пароля: $code вместо 401"
code=$(upload -u wsos:wrong) || fail "выгрузка с неверным паролем: сеть"
[[ $code == 403 ]] || fail "выгрузка с неверным паролем: $code вместо 403"
code=$(upload -u wsos:wsos-secret) || fail "выгрузка с паролем: сеть"
[[ $code == 200 ]] || fail "выгрузка с паролем: $code вместо 200"
body=$(curl -sS --fail-with-body --max-time 60 "$app/simple/wsos-demo/") || fail "/simple/wsos-demo/: $body"
[[ $body == *"$whl"* && $body == *"#sha256="* ]] || fail "нет ссылки на $whl с sha256: $body"
code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 60 "$app/packages/$whl") || fail "скачивание без пароля: сеть"
[[ $code == 401 ]] || fail "скачивание без пароля: $code вместо 401"
curl -sS --fail-with-body --max-time 60 -u wsos:wsos-secret -o "$w/dl.whl" "$app/packages/$whl" || fail "скачивание с паролем"
[[ $(sha256sum "$w/dl.whl" | cut -d' ' -f1) == $(sha256sum "$w/$whl" | cut -d' ' -f1) ]] || fail "скачанный файл отличается от выгруженного"
# Настоящий клиент: pip на хосте скачивает пакет с индекса WS-OS.
mkdir "$w/pip"
"$cache/realapp/venv-pypiserver/bin/pip" download -q --no-deps --no-cache-dir --disable-pip-version-check \
    --index-url "http://wsos:wsos-secret@127.0.0.1:$((HOST_PORT + 2))/simple/" --trusted-host 127.0.0.1 \
    wsos-demo -d "$w/pip" || fail "pip download с индекса WS-OS"
[[ -f $w/pip/$whl ]] || fail "pip не скачал $whl: $(ls "$w/pip")"
ms=$((($(date +%s%N) - start) / 1000000))
log_has "web\[[0-9]*\]: listening: sealed" || fail "pypiserver не запечатан"
no_denials
# pypiserver пишет выгруженный файл без fsync, а том фиксируется сам раз в
# 5 с (COMMIT_PERIOD_MS): ждём фиксацию, иначе kill -9 теряет
# последние записи — это не ошибка приложения, а его обещание долговечности.
sleep 7
kill -9 $qemu; wait $qemu 2>/dev/null || true
cp "$log" "$log.boot1"
start_server python-pypi out/test-python-pypi.img
wait_log "job seed: exited with code 0" 600 || fail "seed после сброса: $(tr -d '\r' <"$log" | grep -a 'seed\[' | tail -5)"
wait_http / 600 || fail "pypiserver после сброса не отвечает"
body=$(curl -sS --fail-with-body --max-time 60 "$app/simple/wsos-demo/") || fail "после сброса /simple/wsos-demo/: $body"
[[ $body == *"$whl"* ]] || fail "после сброса нет $whl"
curl -sS --fail-with-body --max-time 60 -u wsos:wsos-secret -o "$w/dl2.whl" "$app/packages/$whl" || fail "скачивание после сброса"
[[ $(sha256sum "$w/dl2.whl" | cut -d' ' -f1) == $(sha256sum "$w/$whl" | cut -d' ' -f1) ]] || fail "файл после сброса отличается"
no_denials
rm -rf "$w"
echo "ok   pypiserver 2.4.3: bottle на wsgiref: выгрузка wheel (401/403/200), индекс /simple/ со sha256, скачивание с паролем и без, pip download с хоста; за $ms мс в TCG; запечатан; после сброса машины пакет на месте; вне профиля 0, тихих ENOSYS $(metric user_syscall_quiet)"
kill $qemu; wait $qemu 2>/dev/null || true
fi
