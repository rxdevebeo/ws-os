#!/usr/bin/env bash
# Шлюз исходящего HTTP (docs/technical/EGRESS.md, userland/tls-rs/src/out,
# kernel/src/out.rs) в QEMU; получатели — tools/out-mock.py:
#   1. всплеск одинаковых алертов приложения: сообщений не больше предела,
#      число верное, предупреждение ядра посреди всплеска доходит;
#   2. получатель лежит: приложение не ждёт, принятое в очередь переживает
#      обрыв питания и доходит; полная очередь — 503 и предупреждение;
#   3. адрес приложения: пауза, разрешение с консоли, подпись; квота новых
#      переживает удаление, обрыв питания и смену выпуска;
#   4. имя, которое стало указывать на частный адрес, не открывается;
#   5. запрет с консоли удаляет адрес, хост нельзя добавить снова;
#   6. у двух приложений по 32 запроса в работе сразу: шлюзу хватает кучи ядра
#      на все, а имя получателя он спрашивает у DNS один раз на TTL ответа;
#   7. подпись входящего; на чужом порту шлюза — 403 и предупреждение.
# Свой DNS на порту 53 и «адрес в интернете» — в отдельном пространстве имён.
#
#   BURST=N  алертов во всплеске (50000; без KVM — 3000: около 70 в секунду)
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/log.sh
export HOST_PORT=${HOST_PORT:-18580} FIRMWARE=${FIRMWARE:-bios}
if [[ -z ${BURST:-} ]]; then
    [[ ${WSOS_QEMU_ACCEL:-auto} != tcg && -w /dev/kvm ]] && BURST=50000 || BURST=3000
fi
MOCK_PORT=18591      # как в manifests/out.toml
PUBLIC=203.0.113.50  # получатель веб-хуков
HOOK=hook.example.test
MOVED=moved.example.test
SLOW=slow.example.test
today=$(date -u +%F)
fail() {
    echo "FAIL out: $*, каталог: $work" >&2
    # Суточные квоты обнуляются в полночь UTC: прогон через неё не удастся.
    [[ $(date -u +%F) == "$today" ]] || echo "     за время теста сменились сутки UTC: повторите" >&2
    exit 1
}
if [[ ${1:-} != inside ]]; then
    unshare -Urnm true 2>/dev/null || { echo "skip out: нет пространств имён пользователя"; exit 0; }
    BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
    [[ -x $BUN ]] || { echo "skip out: нет $BUN"; exit 0; }
    tls_bin=$(tools/tls-rs.sh) || { (($? == 3)) || { echo "FAIL out: userland/tls-rs не собирается"; exit 1; }; echo "skip out: зависимости tls-rs не в кэше cargo"; exit 0; }
    source tools/env.sh
    mkdir -p out
    work=$PWD/$(mktemp -d out/test-out.XXXXXX)
    mock=$work/mock
    keys=$work/keys
    mkdir -p "$mock" "$keys" "$work/config/ssh" "$work/config/program/out"
    chmod 700 "$keys"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj "/CN=out mock CA" \
        -addext "basicConstraints=critical,CA:TRUE" -keyout "$mock/ca.key" -out "$mock/ca.pem" 2>/dev/null
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=out mock" \
        -keyout "$mock/leaf.key" -out "$mock/leaf.csr" 2>/dev/null
    printf 'subjectAltName=IP:10.0.2.2,DNS:*.example.test\nbasicConstraints=CA:FALSE\n' >"$mock/ext"
    openssl x509 -req -in "$mock/leaf.csr" -CA "$mock/ca.pem" -CAkey "$mock/ca.key" -CAcreateserial -days 30 \
        -extfile "$mock/ext" -out "$mock/leaf.pem" 2>/dev/null
    cat "$mock/leaf.key" "$mock/leaf.pem" >"$mock/server.pem"
    touch "$mock/requests" "$mock/refused"
    for key in host_ed25519 client; do ssh-keygen -q -t ed25519 -N '' -f "$keys/$key"; done
    cp "$keys/client.pub" "$keys/authorized_keys"
    python3 -I tools/ssh-keys.py host-seed "$keys/host_ed25519" >"$work/config/ssh/host_ed25519"
    echo "https://10.0.2.2:$MOCK_PORT/alerts" >"$work/config/program/out/alerts_url"
    echo "mail-$RANDOM$RANDOM" >"$work/config/program/out/mail_key"
    echo "hook-$RANDOM$RANDOM" >"$work/config/program/out/hook_key"
    cp "$mock/ca.pem" "$work/config/program/out/ca"
    rootfs=$(ROOTFS=$work/root BUN=$BUN TLS_BIN=$tls_bin tools/bun-rootfs.sh)
    [[ -x $rootfs/bin/wsos-out ]] || fail "нет /bin/wsos-out в rootfs"
    cat >"$rootfs/app/out.toml" <<EOF
[app.app]
listen = 7001
channels = ["alerts", "mail", "hooks", "slow", "files", "domain", "own"]
verify = ["webapp"]

[app.other]
listen = 7002
channels = ["slow"]

[verify.webapp]
secret = "mail_key"
scheme = "telegram-mini-app"

[channel.files]
to = "https://10.0.2.2:$MOCK_PORT"
secret = "mail_key"
overflow = "refuse"
follow = ["*.example.test"]

[allow.file]
channel = "files"
request = "GET /go/*/*"

[channel.own]
to = "https://10.0.2.2:$MOCK_PORT/own"
secret = "customer"
overflow = "refuse"
customers = 2
seal = "hook_key"

[allow.own]
channel = "own"
request = "GET /stored"

[channel.domain]
to = "https://*.example.test"
overflow = "refuse"

[allow.any]
channel = "domain"
request = "GET /stored/*"

[channel.slow]
to = "https://$SLOW/slow"
wait = "120s"
overflow = "refuse"
per_day = 1000

[channel.alerts]
to = "secret:alerts_url"
from = "kernel"
overflow = "merge"
per_hour = 3
repeat = "2m"

[channel.mail]
to = "https://10.0.2.2:$MOCK_PORT/mail"
overflow = "queue"
secret = "mail_key"
queue_max = 5

[channel.hooks]
to = "dynamic"
overflow = "queue"
sign = "hook_key"
new_per_day = 3
total = 10
hold = "1h"
per_target_day = 100
EOF
    build() { # build ОБРАЗ
        WSOS_SSH_DIR="$keys" OUT="$work/$1" ROOTFS="$rootfs" WSOS_RESTART=1 WSOS_TRUST_GATEWAY=1 \
            MANIFEST=manifests/out.toml SECRETS="$work/config" tools/build.sh >"$work/build.log" 2>&1 ||
            { tail -30 "$work/build.log" >&2; exit 1; }
    }
    build first.img
    # Другой выпуск: другие файлы приложения и сами правила.
    echo "# release 2" >>"$rootfs/app/out.toml"
    build second.img
    truncate -s 256M "$work/data.img"
    exec unshare -Urnm "$0" inside "$work"
fi
work=$2
mock=$work/mock
keys=$work/keys
vm='' net='' receiver=''
stop() {
    [[ -n $vm ]] || return 0
    kill -9 "$vm" 2>/dev/null || true
    wait "$vm" 2>/dev/null || true
    vm=''
}
cleanup() {
    stop
    kill -9 $net $receiver 2>/dev/null || true
    rm -rf "${work:?}/keys"
}
trap cleanup EXIT
ip link set lo up
ip addr add "$PUBLIC/32" dev lo
echo "nameserver 127.0.0.1" >"$work/resolv.conf"
mount --bind "$work/resolv.conf" /etc/resolv.conf
names() { printf '%s %s %s\n' "$HOOK" "$PUBLIC" 1 "$MOVED" "$1" 1 "$SLOW" "$PUBLIC" 300 >"$work/names"; } # имя, адрес, TTL
names "$PUBLIC"
# Имена читаются заново при каждом вопросе, вопросы — в asked.
python3 -I - "$work/names" <<'PY' &
import socket, struct, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 53))
while True:
    q, peer = s.recvfrom(2048)
    at, labels = 12, []
    while q[at]:
        labels.append(q[at + 1 : at + 1 + q[at]].decode())
        at += 1 + q[at]
    names = {name: rest for name, *rest in map(str.split, open(sys.argv[1]))}
    name = ".".join(labels).lower()
    ip, ttl = names.get(name, (None, 0))
    with open(sys.argv[1] + ".asked", "a") as f:
        f.write(name + "\n")
    kind = struct.unpack(">H", q[at + 1 : at + 3])[0]
    rr = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, int(ttl), 4) + socket.inet_aton(ip) if ip and kind == 1 else b""
    s.sendto(q[:2] + struct.pack(">HHHHH", 0x8180 if ip else 0x8183, 1, bool(rr), 0, 0) + q[12 : at + 5] + rr, peer)
PY
net=$!
# На 443 — все адреса: частный открылся бы, не проверяй его шлюз.
python3 -I tools/out-mock.py "0.0.0.0:443,127.0.0.1:$MOCK_PORT" "$mock" >"$mock/out" 2>&1 &
receiver=$!

wait_for() { # wait_for СЕКУНД КОМАНДА…
    for ((w = 0; w < $1 * 2; w++)); do
        "${@:2}" >/dev/null 2>&1 && return 0
        sleep .5
    done
    return 1
}
app=http://127.0.0.1:$((HOST_PORT + 2))
other=http://127.0.0.1:$((HOST_PORT + 3))
boot() { # boot ИМЯ ОБРАЗ
    log=$work/$1.log
    MACHINE=q35 MEMORY=2G CPU=max APP_PORT=3000 TLS_PORT=3100 IMG="$work/$2" DISK= RELEASE_DISK= \
        DATA_DISK="$work/data.img" tools/qemu.sh </dev/null >"$log" 2>&1 &
    vm=$!
    wait_for 120 in_log "wsos-out: channels: " || fail "шлюз не запустился"
    wait_for 60 curl -sf "$app/" || fail "app не отвечает"
    wait_for 60 curl -sf "$other/" || fail "other не отвечает"
}
in_log() { grep -aq -- "$1" "$log"; }
console() {
    timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes \
        -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
# ask ПУТЬ [АРГУМЕНТЫ curl…] — ответ шлюза приложению и код
ask() { curl -s --max-time 60 -w '%{http_code}' "${@:2}" "$app/?to=http://127.0.0.1:7001$1"; }
json=(-H 'Content-Type: application/json')
add() { ask /hooks/targets "${json[@]}" -d "{\"url\":\"https://$1\"}"; }
field() { sed -nE "s/.*\"$1\":\"([^\"]*)\".*/\1/p"; }
seen() { grep -c -- "$1" "$mock/requests" || true; }
shows() { grep -q "$1" <<<"$(console out)"; } # состояние обновляется раз в секунду
came() { (($(seen "$1") > 0)); }

wait_for 10 grep -q ready "$mock/out" || fail "получатель не запустился: $(cat "$mock/out")"
boot first first.img

# 1. Всплеск.
curl -s "$app/burst?n=$BURST" >/dev/null
sleep 3
curl -s --max-time 10 "$other/exit" >/dev/null || true
done_burst() { grep -q '"ms"\|error' <<<"$(curl -s "$app/burst")"; }
wait_for 600 done_burst || fail "всплеск не закончился"
result=$(curl -s "$app/burst")
[[ $result == "{\"accepted\":$BURST,"* ]] || fail "принято не всё: $result"
total() {
    python3 -I - "$mock/requests" "$BURST" <<'PY'
import json, sys
sent = [json.loads(json.loads(l)["body"]) for l in open(sys.argv[1]) if '"/alerts"' in l]
app = [m for m in sent if m["source"] == "program"]
kernel = [m for m in sent if m["source"] == "kernel"]
assert len(app) <= 3 and len(kernel) <= 3, (len(app), len(kernel))
assert all(m["program"] == "app" and m["text"].startswith("WS-OS test-vm, program app\n[app] ") for m in app), app
assert any("other: exited with code 1" in m["text"] for m in kernel), kernel
count = sum(g["count"] for m in app for g in m["groups"])
print(count, len(app))
assert count == int(sys.argv[2]), count
PY
}
wait_for 280 total || fail "число алертов: $(total 2>&1 | tail -3)"
echo "ok   всплеск $result: число и сообщений — $(total), предупреждение ядра дошло"

# 2. Очередь.
touch "$mock/down"
for i in 1 2 3 4 5; do
    started=$(date +%s%N)
    got=$(ask /mail "${json[@]}" -d "{\"n\":$i}" -H "Idempotency-Key: mail-$i")
    [[ $got == "{\"id\":\"mail-$i\"}"*202 ]] || fail "письмо $i: $got"
    ((($(date +%s%N) - started) / 1000000 < 5000)) || fail "приложение ждало получателя"
done
[[ $(ask /mail "${json[@]}" -d '{"n":1}' -H 'Idempotency-Key: mail-1') == *202 ]] || fail "повтор ключа"
got=$(ask /mail "${json[@]}" -d '{"n":6}')
[[ $got == '{"error":"the queue is full"}'*503 ]] || fail "полная очередь: $got"
wait_for 20 in_log 'WARNING: mail: the queue is full (5 messages' || fail "нет предупреждения о полной очереди"
wait_for 10 shows '^mail: 5 of 5 messages wait' || fail "команда out: $(console out)"
wait_for 30 grep -q '"/mail"' "$mock/refused" || fail "отправки не было"
stop
boot second first.img
sleep 5
[[ $(seen '"/mail"') == 0 ]] || fail "письмо ушло при недоступном получателе"
rm "$mock/down"
mails() {
    python3 -I - "$mock/requests" "$(<"$work/config/program/out/mail_key")" <<'PY'
import json, sys
got = {}
for r in map(json.loads, open(sys.argv[1])):
    if r["path"] == "/mail":
        h = {k.lower(): v for k, v in r["headers"].items()}
        assert h["authorization"] == f"Bearer {sys.argv[2]}", h
        got[h["idempotency-key"]] = json.loads(r["body"])["n"]
assert got == {f"mail-{i}": i for i in range(1, 6)}, got
PY
}
wait_for 330 mails || fail "письма после обрыва питания: $(mails 2>&1 | tail -2)"
echo "ok   получатель лежал, питание пропало — все 5 писем дошли; шестое отвергнуто, владелец предупреждён"

# 3. Адреса приложения.
got=$(add "$HOOK/in?key=hidden")
[[ $got == *'"state":"held"'*201 ]] || fail "адрес не добавлен: $got"
id=$(field id <<<"$got")
secret=$(field secret <<<"$got")
wait_for 10 in_log "WARNING: hooks: new address $id at $HOOK" || fail "владелец не узнал об адресе"
in_log 'key=hidden' && fail "путь веб-хука в логе"
[[ $(ask "/hooks/$id" "${json[@]}" -d '{"event":"paid"}') == *202 ]] || fail "веб-хук не принят"
sleep 5
came '"/in?key=hidden"' && fail "веб-хук ушёл до конца паузы"
wait_for 10 shows "$id $HOOK held for" || fail "команда out: $(console out)"
grep -q 'is approved' <<<"$(console out approve hooks "$id")" || fail "адрес не разрешён"
wait_for 30 came '"/in?key=hidden"' || fail "веб-хук не дошёл: $(grep -a wsos-out "$log" | tail -3)"
python3 -I - "$mock/requests" "$secret" <<'PY' || fail "подпись веб-хука"
import base64, hashlib, hmac, json, sys
(r,) = [r for r in map(json.loads, open(sys.argv[1])) if r["path"].startswith("/in")]
h = {k.lower(): v for k, v in r["headers"].items()}
key = base64.b64decode(sys.argv[2].removeprefix("whsec_"))
text = f'{h["webhook-id"]}.{h["webhook-timestamp"]}.{r["body"]}'
want = base64.b64encode(hmac.new(key, text.encode(), hashlib.sha256).digest()).decode()
assert h["webhook-signature"] == f"v1,{want}", h
assert r["body"] == '{"event":"paid"}' and h["host"] == "hook.example.test", r
PY
got=$(add "$MOVED/in2")
[[ $got == *201 ]] || fail "второй адрес: $got"
moved=$(field id <<<"$got")
got=$(add "$HOOK/third")
[[ $got == *201 ]] || fail "третий адрес: $got"
over() { [[ $(add "$HOOK/$1") == *'daily limit of new addresses'*429 ]]; }
over fourth || fail "четвёртый адрес сверх квоты"
[[ $(ask "/hooks/targets/$(field id <<<"$got")" -X DELETE) == *200 ]] || fail "адрес не удалён"
over fourth || fail "удаление вернуло квоту"
[[ $(ask /own/keys "${json[@]}" -d '{"id":"c1","key":"key-of-customer"}') == *201 ]] || fail "ключ клиента не принят"
[[ $(add 10.0.2.2/x) == *400 && $(add "$HOOK:8443/x") == *400 ]] || fail "адрес не по правилам принят"
stop
boot third first.img
over fourth || fail "обрыв питания вернул квоту"
stop
boot fourth second.img
over fourth || fail "смена выпуска вернула квоту"
echo "ok   адрес: пауза, разрешение владельца, подпись; квоту не вернули удаление, перезапуск и другой выпуск"

# 4. Имя стало частным.
console out approve hooks "$moved" >/dev/null || fail "второй адрес не разрешён"
[[ $(ask "/hooks/$moved" -d one) == *202 ]] || fail "веб-хук не принят"
wait_for 30 came '"/in2"' || fail "веб-хук на второй адрес не дошёл"
names 10.0.2.2
sleep 3
[[ $(ask "/hooks/$moved" -d two) == *202 ]] || fail "веб-хук не принят"
wait_for 30 in_log "$MOVED: points to 10.0.2.2, not to the internet" || fail "частный адрес: $(grep -a wsos-out "$log" | tail -3)"
sleep 6
[[ $(seen '"/in2"') == 1 ]] || fail "запрос ушёл на частный адрес"
echo "ok   имя, которое стало указывать на частный адрес, не открывается"

# Ключ клиента пережил обрывы питания и другой выпуск.
got=$(ask /own/c1/stored)
[[ $got == *200 ]] || fail "запрос с ключом клиента: $got"
came '"/own/stored".*Bearer key-of-customer' || fail "ключ клиента не ушёл"
got=$(ask /own/keys/c1)
[[ $got == '{"saved":true}'*200 && $(ask /own/c2/stored) == *404 ]] || fail "ключи клиентов: $got"
grep -aqF key-of-customer "$work/data.img" && fail "ключ клиента открытым текстом на томе"
echo "ok   ключ клиента: сохранён зашифрованным, уходит с запросом, программе не отдаётся"

# Перенаправление: на имя из правил шлюз идёт сам и без ключа.
got=$(ask "/files/go/$HOOK/stored")
[[ $got == '{"id": "re_1"}'*200 ]] || fail "перенаправление: $got"
python3 -I - "$mock/requests" "$(<"$work/config/program/out/mail_key")" <<'PY' || fail "ключ при перенаправлении"
import json, sys
sent = [r for r in map(json.loads, open(sys.argv[1])) if r["path"] == "/stored" or r["path"].startswith("/go/")]
assert [r["path"] for r in sent] == ["/go/hook.example.test/stored", "/stored"], sent
assert sys.argv[2] in json.dumps(sent[0]) and sys.argv[2] not in json.dumps(sent[1]), sent
PY
got=$(ask "/files/go/evil.test/stored")
[[ $got == *302 ]] || fail "перенаправление не по правилам: $got"
got=$(ask "/domain/$HOOK/stored/a")
[[ $got == *200 ]] && came '"/stored/a"' || fail "хост из пути: $got"
[[ $(ask /domain/evil.test/stored/a) == *403 ]] || fail "чужой хост принят"
# Имя ведёт в частную сеть — не открывается ни тем, ни другим путём.
[[ $(ask "/files/go/$MOVED/private") == *502 && $(ask "/domain/$MOVED/stored/private") == *502 ]] ||
    fail "частный адрес открылся"
came 'private", "headers": {"Host": "moved' && fail "запрос ушёл на частный адрес"
echo "ok   перенаправление и хост из пути: только имена из правил, без ключа и не в частную сеть"

# 5. Запрет.
grep -q "$HOOK is denied" <<<"$(console out deny hooks "$id")" || fail "адрес не запрещён"
[[ $(ask "/hooks/$id" -d x) == *404 ]] || fail "запрещённый адрес принимает"
[[ $(add "$HOOK/again") == *'denied this host'*403 ]] || fail "запрещённый хост добавлен снова"
console out deny hooks t0 >/dev/null 2>&1 && fail "запрещён несуществующий адрес"
wait_for 10 shows "denied: $HOOK" || fail "запрета нет в команде out"
echo "ok   запрет с консоли: адрес удалён, хост не добавить"

# 6. Два приложения по 32 запроса.
curl -sf --max-time 30 "$app/many?to=http://127.0.0.1:7001/slow&n=32" >/dev/null || fail "app не ответила"
curl -sf --max-time 30 "$other/many?to=http://127.0.0.1:7002/slow&n=32" >/dev/null || fail "other не ответила"
answered() { { curl -s --max-time 10 "$app/many"; curl -s --max-time 10 "$other/many"; } >"$work/slow"; (($(wc -l <"$work/slow") == 64)); }
wait_for 150 answered || true
codes=$(cut -c1-3 "$work/slow" | sort | uniq -c | tr -s ' \n' ' ')
peak=$(sed -nE 's/.*"peak": ([0-9]+).*/\1/p' "$work/slow" | sort -n | tail -1)
[[ $codes == " 64 201 " ]] || fail "64 запроса двух приложений:$codes, сразу ${peak:-0}, $(grep -a 'used up' "$log" | tail -3)"
((peak == 64)) || fail "сразу шло $peak запросов из 64"
asked=$(grep -cx "$SLOW" "$work/names.asked")
((asked <= 3)) || fail "вопросов DNS об одном имени: $asked"
echo "ok   два приложения по 32 запроса сразу, вопросов DNS: $asked"

# 7. Подпись входящего: ключ остаётся у шлюза.
signed() { # signed НОМЕР — initData пользователя НОМЕР, подписан ли он — решает шлюз
    python3 -I - "$(<"$work/config/program/out/mail_key")" "$1" <<'PY'
import hashlib, hmac, sys, time, urllib.parse
fields = {"auth_date": str(int(time.time())), "user": '{"id":42}'}
text = "\n".join(f"{k}={v}" for k, v in sorted(fields.items()))
key = hmac.new(b"WebAppData", sys.argv[1].encode(), hashlib.sha256).digest()
tag = hmac.new(key, text.encode(), hashlib.sha256).hexdigest()
fields["user"] = f'{{"id":{sys.argv[2]}}}'
print(urllib.parse.urlencode({**fields, "hash": tag}), end="")
PY
}
got=$(ask /verify/webapp -d "$(signed 42)")
[[ $got == '{"valid":true}'*200 ]] || fail "верная подпись: $got"
got=$(ask /verify/webapp -d "$(signed 43)")
[[ $got == '{"valid":false,'*403 ]] || fail "подмена: $got"
got=$(curl -s --max-time 60 -w '%{http_code}' -d x "$other/?to=http://127.0.0.1:7002/verify/webapp")
[[ $got == *404 ]] || fail "чужая проверка: $got"
echo "ok   подпись входящего: верная принята, подмена отвергнута, другой программе проверка не дана"
got=$(curl -s --max-time 60 -w '%{http_code}' -d "$(signed 42)" "$other/?to=http://127.0.0.1:7001/verify/webapp")
[[ $got == *403 ]] || fail "порт app отвечает программе other: $got"
wait_for 10 in_log "this port is for the program app, not other" || fail "о чужой программе не предупредили"
echo "ok   порт app: программе other отказано, владелец предупреждён"

grep -aqF -f "$work/config/program/out/mail_key" "$work"/*.log && fail "ключ в логе"
grep -a 'out: exited with code' "$work"/*.log && fail "шлюз падал"
no_panic "$work"/*.log || fail "ошибка в логе ядра"
echo "ok   out"
