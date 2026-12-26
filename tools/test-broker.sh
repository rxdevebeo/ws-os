#!/usr/bin/env bash
# Платежи через шлюз исходящего HTTP (docs/technical/EGRESS.md, канал refuse с
# правилами) в QEMU; поставщик API — на хосте по HTTPS (tools/out-mock.py):
#   1. разрешённая операция доходит с ключом, программа ключа не видит;
#   2. сумма сверх предела, чужой путь и лишнее поле до поставщика не доходят;
#   3. программа без права не достаёт ни шлюза, ни поставщика напрямую;
#   4. ответ поставщика с ключом внутри программе не отдаётся;
#   5. суточная квота переживает обрыв питания;
#   6. ключа нет в логе;
#   7. канал со stream = true отдаёт части ответа по мере прихода;
#   8. форма с файлом доходит без изменений, чужое поле и лишний размер — нет;
#   9. шлюз сам получает токен по ключу сервисного аккаунта, программа его не
#      видит, на второй запрос новый не просит;
#  10. хранилище с подписью AWS SigV4: файл, список, чтение; чужое действие и
#      перезапись — отказ.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip broker: нет $BUN"; exit 0; }
tls_bin=$(tools/tls-rs.sh) || { (($? == 3)) || { echo "FAIL broker: userland/tls-rs не собирается"; exit 1; }; echo "skip broker: зависимости tls-rs не в кэше cargo"; exit 0; }
source tools/env.sh
source tools/log.sh
mkdir -p out
work=$(mktemp -d out/test-broker.XXXXXX)
keys=$(mktemp -d)
export HOST_PORT=${HOST_PORT:-18480} FIRMWARE=${FIRMWARE:-bios}
MOCK_PORT=$((HOST_PORT + 50))
free_port "$MOCK_PORT"
manifest_ports manifests/out-pay.toml 18491 "$MOCK_PORT" >"$work/out-pay.toml"
mock=$work/mock
vm=
mock_pid=
log=
stop() {
    [[ -n $vm ]] || return 0
    kill -9 "$vm" 2>/dev/null || true
    wait "$vm" 2>/dev/null || true
    vm=
}
cleanup() {
    stop
    [[ -z $mock_pid ]] || kill "$mock_pid" 2>/dev/null || true
    rm -f "${keys:?}"/{host_ed25519,client}{,.pub} "${keys:?}/authorized_keys"
    rmdir "${keys:?}"
}
trap cleanup EXIT
fail() {
    echo "FAIL broker: $*, лог: $log, поставщик: $mock" >&2
    exit 1
}
mkdir -p "$mock" "$work/config/ssh" "$work/config/program/out"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj "/CN=broker mock CA" \
    -addext "basicConstraints=critical,CA:TRUE" -keyout "$mock/ca.key" -out "$mock/ca.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=broker mock" \
    -keyout "$mock/leaf.key" -out "$mock/leaf.csr" 2>/dev/null
printf 'subjectAltName=IP:10.0.2.2\nbasicConstraints=CA:FALSE\n' >"$mock/ext"
openssl x509 -req -in "$mock/leaf.csr" -CA "$mock/ca.pem" -CAkey "$mock/ca.key" -CAcreateserial -days 30 \
    -extfile "$mock/ext" -out "$mock/leaf.pem" 2>/dev/null
cat "$mock/leaf.key" "$mock/leaf.pem" >"$mock/server.pem"
touch "$mock/requests"
python3 -I tools/out-mock.py "127.0.0.1:$MOCK_PORT" "$mock" >"$mock/out" 2>&1 &
mock_pid=$!
for ((i = 0; i < 50; i++)); do
    grep -q ready "$mock/out" && break
    sleep .2
done
grep -q ready "$mock/out" || fail "поставщик не запустился: $(cat "$mock/out")"

for key in host_ed25519 client; do ssh-keygen -q -t ed25519 -N '' -f "$keys/$key"; done
cp "$keys/client.pub" "$keys/authorized_keys"
python3 -I tools/ssh-keys.py host-seed "$keys/host_ed25519" >"$work/config/ssh/host_ed25519"
secret=hidden-$RANDOM$RANDOM$RANDOM
echo "$secret" >"$work/config/program/out/pay_key"
cp "$mock/ca.pem" "$work/config/program/out/provider_ca"
aws=aws/+$RANDOM$RANDOM$RANDOM
echo "$aws" | tee "$mock/aws_key" >"$work/config/program/out/aws_key"
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=shop client" \
    -keyout "$mock/client.key" -out "$mock/client.csr" 2>/dev/null
openssl x509 -req -in "$mock/client.csr" -CA "$mock/ca.pem" -CAkey "$mock/ca.key" -CAcreateserial -days 30 \
    -extfile <(echo basicConstraints=CA:FALSE) 2>/dev/null |
    cat - "$mock/client.key" >"$work/config/program/out/client_pem"
openssl genpkey -algorithm RSA -out "$mock/account.key" 2>/dev/null
openssl pkey -in "$mock/account.key" -pubout -out "$mock/account.pub"
# Файл ключа — как от Google: JSON из многих строк.
python3 -I - "$mock/account.key" >"$work/config/program/out/account_key" <<'PY'
import json, sys
key = {"type": "service_account", "private_key_id": "k1", "private_key": open(sys.argv[1]).read()}
print(json.dumps(key | {"client_email": "app@project.test", "token_uri": "https://evil.test/"}, indent=2))
PY
rootfs=$(ROOTFS=$work/root BUN=$BUN TLS_BIN=$tls_bin tools/bun-rootfs.sh)
[[ -x $rootfs/bin/wsos-out ]] || fail "нет /bin/wsos-out в rootfs"
cat >"$rootfs/app/out.toml" <<EOF
[app.app]
listen = 7001
channels = ["pay", "events", "files", "cloud", "s3", "live"]

[channel.pay]
to = "https://10.0.2.2:$MOCK_PORT"
overflow = "refuse"
secret = "pay_key"
forward = ["Idempotency-Key"]

[allow.refund]
channel = "pay"
request = "POST /v1/refunds"
body = "form"
fields = ["amount", "currency"]
max = ["amount=5000"]
values = ["currency=eur|usd"]
per_day = 2

[allow.read]
channel = "pay"
request = "GET /v1/*"

[channel.events]
to = "https://10.0.2.2:$MOCK_PORT/v1"
overflow = "refuse"
secret = "pay_key"
stream = true

[allow.events]
channel = "events"
request = "GET /stream"

[channel.files]
to = "https://10.0.2.2:$MOCK_PORT/v1"
overflow = "refuse"
secret = "pay_key"
body_mib = 8

[allow.upload]
channel = "files"
request = "POST /sendDocument"
body = "multipart"
fields = ["chat_id"]
files = ["document"]
values = ["chat_id=42"]
per_day = 10

[token.cloud]
grant = "service_account"
url = "https://10.0.2.2:$MOCK_PORT/token"
secret = "account_key"
scope = "files.read"

[channel.cloud]
to = "https://10.0.2.2:$MOCK_PORT/v1"
overflow = "refuse"
token = "cloud"
cert = "client_pem"

[allow.cloud]
channel = "cloud"
request = "GET /*"

[aws.main]
key_id = "AKIATEST"
secret = "aws_key"
region = "eu-central-1"
service = "s3"

[channel.s3]
to = "https://10.0.2.2:$MOCK_PORT/bucket"
overflow = "refuse"
aws = "main"
body_mib = 4

[allow.put]
channel = "s3"
request = "PUT /photos/*"
body = "raw"
type = "image/jpeg"
headers = ["If-None-Match: *"]
per_day = 100

[allow.get]
channel = "s3"
request = "GET /photos/*"

[allow.list]
channel = "s3"
request = "GET /"
body = "query"
fields = ["list-type", "prefix"]

[channel.live]
to = "https://10.0.2.2:$MOCK_PORT/live"
overflow = "refuse"

[allow.live]
channel = "live"
request = "GET /"
body = "websocket"
fields = ["?v"]

[allow.hello]
channel = "live"
request = "SEND /"
body = "json"
fields = ["op", "d.token", "d.name"]
values = ["op=2|9", "d.token={pay_key}"]
per_day = 10

[allow.beat]
channel = "live"
request = "SEND /"
body = "json"
fields = ["op"]
values = ["op=1|5"]
per_minute = 100
EOF
WSOS_SSH_DIR="$keys" OUT="$work/wsos.img" ROOTFS="$rootfs" WSOS_RESTART=1 \
    MANIFEST=$work/out-pay.toml SECRETS="$work/config" tools/build.sh >"$work/build.log" 2>&1 ||
    { tail -30 "$work/build.log" >&2; exit 1; }
truncate -s 256M "$work/data.img"

wait_for() { # wait_for СЕКУНД КОМАНДА…
    for ((w = 0; w < $1 * 2; w++)); do
        "${@:2}" >/dev/null 2>&1 && return 0
        sleep .5
    done
    return 1
}
boot() { # boot ИМЯ
    log=$work/$1.log
    MACHINE=q35 MEMORY=2G CPU=max APP_PORT=3000 TLS_PORT=3100 IMG="$work/wsos.img" DISK= RELEASE_DISK= \
        DATA_DISK="$work/data.img" tools/qemu.sh </dev/null >"$log" 2>&1 &
    vm=$!
    wait_for 120 grep -aq "wsos-out: app: port 7001" "$log" || fail "шлюз не запустился"
    wait_for 60 curl -sf "$app/" || fail "app не отвечает"
    wait_for 60 curl -sf "$other/" || fail "other не отвечает"
}
app=http://127.0.0.1:$((HOST_PORT + 2))
other=http://127.0.0.1:$((HOST_PORT + 3))
# ask ПРОГРАММА АДРЕС [АРГУМЕНТЫ curl…] — тело и код ответа
ask() { curl -s --max-time 60 -w '%{http_code}' "${@:3}" "$1/?to=$2"; }
pay=http://127.0.0.1:7001/pay
# Чужой секрет и запрещённое соединение — признаки взлома: адрес, чей запрос
# был в работе, ядро банит. Здесь это сам тест.
forgive() {
    timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes \
        -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 unban 10.0.2.2 </dev/null >/dev/null || true
}
seen() { wc -l <"$mock/requests"; }

boot first
got=$(ask "$app" $pay/v1/refunds -d 'amount=100&currency=eur' -H 'Idempotency-Key: k1' -H 'X-Other: no')
[[ $got == '{"id": "re_1"}201' ]] || fail "возврат: $got"
python3 -I - "$mock/requests" "$secret" <<'PY' || fail "запрос у поставщика"
import json, sys
(r,) = [json.loads(l) for l in open(sys.argv[1])]
h = {k.lower(): v for k, v in r["headers"].items()}
assert (r["method"], r["path"], r["body"]) == ("POST", "/v1/refunds", "amount=100&currency=eur"), r
assert h["authorization"] == f"Bearer {sys.argv[2]}", h
assert h["idempotency-key"] == "k1" and "x-other" not in h, h
PY
got=$(curl -s --max-time 60 "$app/secret")
[[ $got == ENOENT || $got == EACCES ]] || fail "программа читает ключ: $got"
forgive
echo "ok   разрешённая операция дошла с ключом, программа его не видит"

before=$(seen)
denied() { # denied КОД АРГУМЕНТЫ ask…
    local got
    got=$(ask "$app" "${@:2}")
    [[ $got == '{"error":'*"$1" ]] || fail "ожидался отказ $1: $got"
}
denied 403 $pay/v1/refunds -d 'amount=5001&currency=eur'
denied 403 $pay/v1/refunds -d 'amount=1&currency=eur&destination=me'
denied 400 $pay/v1/refunds -d 'amount=1&amount=5000&currency=eur'
denied 403 $pay/v1/payouts -d 'amount=1&currency=eur'
denied 403 $pay/v1/balance%3Fall=1
(($(seen) == before)) || fail "отказанное дошло до поставщика"
log_has 'wsos-out: app: refused: POST /pay/v1/payouts' || fail "отказа нет в логе"
echo "ok   сумма сверх предела, чужой путь, лишнее и повторное поле — отказ до отправки"

for case in "$other $pay/v1/balance" "$other https://10.0.2.2:$MOCK_PORT/v1/balance" "$app https://10.0.2.2:$MOCK_PORT/v1/balance"; do
    got=$(ask $case)
    [[ $got == failed:*599 ]] || fail "$case: $got"
    forgive
done
(($(seen) == before)) || fail "запрос без права дошёл"
echo "ok   чужая программа не достаёт шлюза, а поставщика напрямую не достаёт никто, кроме него"

got=$(ask "$app" $pay/v1/echo)
[[ $got == '{"error":'*502 ]] || fail "ответ с ключом отдан: $got"
grep -q '"/v1/echo"' "$mock/requests" || fail "запрос echo не дошёл"
echo "ok   ответ поставщика с ключом внутри удержан"

got=$(curl -s --max-time 60 "$app/stream?to=http://127.0.0.1:7001/events/stream")
python3 -I - "$got" <<'PY' || fail "поток: $got"
import json, sys
parts = json.loads(sys.argv[1])
assert "".join(p["text"] for p in parts) == "data: 1\n\ndata: 2\n\n", parts
# Между событиями поставщик ждёт 3 с: собранный целиком ответ пришёл бы разом.
assert parts[-1]["ms"] - parts[0]["ms"] > 2000, parts
PY
echo "ok   части потокового ответа приходят до его конца"

upload() { curl -s --max-time 120 "$app/upload?to=http://127.0.0.1:7001/files/sendDocument&$1"; }
before=$(seen)
got=$(upload mib=6)
python3 -I - "$got" "$mock/requests" <<'PY' || fail "файл: $got"
import json, sys
got = json.loads(sys.argv[1])
sent = json.loads(open(sys.argv[2]).readlines()[-1])
assert got["status"] == 201, got
assert (sent["path"], sent["body"]) == ("/v1/sendDocument", got["sha256"]), sent
PY
[[ $(upload 'mib=1&chat=7') == '{"status":403,'* ]] || fail "чужой получатель файла"
[[ $(upload mib=9) != *'"status":2'* ]] || fail "файл сверх body_mib принят"
(($(seen) == before + 1)) || fail "отказанный файл дошёл до поставщика"
echo "ok   форма с файлом в 6 МиБ дошла без изменений, чужое поле и лишний размер — отказ"

cloud=http://127.0.0.1:7001/cloud
for i in 1 2; do
    got=$(ask "$app" $cloud/files)
    [[ $got == '{"id": "re_1"}200' ]] || fail "запрос $i с токеном: $got"
done
got=$(ask "$app" $cloud/echo)
[[ $got == '{"error":'*502 ]] || fail "ответ с токеном отдан: $got"
python3 -I - "$mock/requests" <<'PY' || fail "токен у поставщика"
import json, sys
seen = [json.loads(l) for l in open(sys.argv[1])]
assert len([r for r in seen if r["path"] == "/token"]) == 1, "новый токен на каждый запрос"
used = {r["headers"]["Authorization"] for r in seen if r["path"] in ("/v1/files", "/v1/echo") and "token-" in r["headers"]["Authorization"]}
assert len(used) == 1 and used.pop().startswith("Bearer token-"), used
PY
echo "ok   токен получен по ключу сервисного аккаунта один раз, программа его не видит"
python3 -I - "$mock/requests" <<'PY' || fail "сертификат клиента"
import json, sys
seen = {(r["path"].startswith("/v1/"), "token-" in r["headers"].get("Authorization", ""), r["client"])
        for r in map(json.loads, open(sys.argv[1]))}
assert (True, True, "shop client") in seen and (True, False, None) in seen, seen
assert (True, True, None) not in seen and (True, False, "shop client") not in seen, seen
PY
echo "ok   сертификат клиента видит только поставщик своего канала"

s3=http://127.0.0.1:7001/s3
head -c 1500000 /dev/urandom >"$work/photo"
sum=$(sha256sum "$work/photo" | cut -d' ' -f1)
name='a@b:1!.jpg'
got=$(ask "$app" "$s3/photos/$name" -X PUT -H 'Content-Type: image/jpeg' --data-binary "@$work/photo")
[[ $got == '{}200' ]] || fail "файл в хранилище: $got"
got=$(ask "$app" "$s3/photos/$name" -X PUT -H 'Content-Type: image/jpeg' -d other)
[[ $got == '{"error": "PreconditionFailed"}412' ]] || fail "файл перезаписан: $got"
got=$(ask "$app" "$s3/photos/$name")
[[ $got == "{\"sha256\": \"$sum\"}200" ]] || fail "файл из хранилища: $got"
grep -qi '^etag: "v1"' <<<"$(curl -s --max-time 60 -o /dev/null -D - "$app/?to=$s3/photos/$name")" ||
    fail "ETag не дошёл до программы"
got=$(ask "$app" "$s3/%3Flist-type=2%26prefix=photos%252Fa")
[[ $got == "{\"keys\": [\"/bucket/photos/$name\"]}200" ]] || fail "список хранилища: $got"
before=$(seen)
denied 403 "$s3/photos/$name%3Facl" -X PUT -d x
denied 403 "$s3/photos/$name" -X DELETE
denied 415 "$s3/photos/page" -X PUT -H 'Content-Type: text/html' -d x
(($(seen) == before)) || fail "чужое действие дошло до хранилища"
grep -qF "$aws" "$mock/requests" && fail "ключ AWS ушёл с запросом"
echo "ok   хранилище с подписью AWS: файл, чтение и список; перезаписать нельзя, ключ с запросом не уходит"

live() { # live СООБЩЕНИЕ… — ответ приложения
    local send
    send=$(python3 -I -c 'import json, sys, urllib.parse as u; print(u.quote(json.dumps(sys.argv[1:])))' "$@")
    curl -s --max-time 60 "$app/live?to=ws://127.0.0.1:7001/live/%3Fv=10&send=$send"
}
got=$(live '{"op":2,"d":{"token":"{pay_key}","name":"{pay_key}"}}' '{"op":1}' '{"op":5}')
[[ $got == '{"got":["hello","op 2","op 1",300000],"code":1000,"reason":""}' ]] || fail "WebSocket: $got"
tail -3 "$mock/requests" | head -1 | python3 -I -c 'import json, sys
d = json.loads(json.loads(sys.stdin.read())["body"])["d"]
assert d == {"token": sys.argv[1], "name": "{pay_key}"}, d' "$secret" || fail "первое сообщение WebSocket"
before=$(seen)
got=$(live '{"op":3}')
[[ $got == '{"got":["hello"],"code":1008,"reason":"this message is not allowed"}' ]] || fail "чужое сообщение: $got"
got=$(live '{"op":2,"d":{"token":"mine"}}')
[[ $got == *1008* ]] || fail "свой ключ в сообщении: $got"
(($(seen) == before)) || fail "чужое сообщение дошло до поставщика"
got=$(live '{"op":9,"d":{"token":"{pay_key}"}}')
[[ $got == '{"got":["hello"],"code":1008,"reason":"the message contains the key"}' ]] || fail "ключ в сообщении: $got"
echo "ok   WebSocket: ключ в первом сообщении ставит шлюз, чужое сообщение и ответ с ключом закрывают соединение"

[[ $(ask "$app" $pay/v1/refunds -d 'amount=100&currency=eur') == *201 ]] || fail "второй возврат"
stop
boot second
denied 429 $pay/v1/refunds -d 'amount=100&currency=eur'
[[ $(ask "$app" $pay/v1/balance) == *200 ]] || fail "чтение после перезапуска"
echo "ok   суточная квота пережила обрыв питания"

grep -aqF "$secret" "$work"/*.log && fail "ключ в логе"
grep -aqF "$aws" "$work"/*.log && fail "ключ AWS в логе"
grep -aq "token-[0-9]\|BEGIN PRIVATE" "$work"/*.log && fail "токен или ключ аккаунта в логе"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
no_panic "$work"/*.log || fail "ошибка в логе ядра"
echo "ok   broker"
