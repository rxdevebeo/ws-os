#!/usr/bin/env bash
# ACME в QEMU (этап 14, kernel/src/acme.rs, userland/tls-rs/src/bin/wsos-acme.rs,
# manifests/acme.toml) против тестового УЦ на хосте (tools/acme-mock.py: JWS
# ES256, nonce, HTTP-01, CSR — как у настоящего; первый nonce отвергается):
#   - сертификатов в образе нет: wsos-acme выпускает shop.test и
#     www.shop.test, проверка HTTP-01 идёт через порт 80 ядра мимо
#     ssl_redirect, ядро ставит пакет (терминатор запускается с ним), HTTPS
#     отвечает сертификатом УЦ с ключом P-384 для обоих имён;
#   - часы переведены посреди выпуска: клиент разбужен, но второго такого же
#     сертификата не заказывает;
#   - чужой токен — 404 клиента, не редирект; у сервера без ACME путь
#     проверки идёт его программе;
#   - tls renew shop — новый сертификат с ключом P-384 для обоих имён;
#     tls renew blog — отказ (у blog нет ACME);
#   - после перезагрузки сертификат — с тома, нового выпуска нет, ключ
#     учётной записи сохранён в /data/acme;
#   - обычная выгрузка тома (`volume export`) ключа учётной записи и его
#     отложенных копий не содержит, а с --system содержит;
#   - три сдачи за сутки, две перезагрузки: четвёртого выпуска нет;
#   - часы на 3 дня позади (сертификат УЦ «ещё не действует»), выпуск
#     срывается; часы сверены — клиент повторяет сразу, а не через свою паузу;
#   - ядро отвергло сертификат: пауза переживает перезагрузку и подводку часов
#     после неё.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip acme: нет $BUN"; exit 0; }
python3 -c "import cryptography" 2>/dev/null || { echo "skip acme: нет python3-cryptography"; exit 0; }
tls_bin=$(tools/tls-rs.sh) || { (($? == 3)) || { echo "FAIL acme: userland/tls-rs не собирается"; exit 1; }; echo "skip acme: зависимости tls-rs не в кэше cargo"; exit 0; }
rootfs=$(BUN=$BUN TLS_BIN=$tls_bin ROOTFS=${WSOS_TARGET_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/target}/rootfs-tls tools/bun-rootfs.sh)
export HOST_PORT=${HOST_PORT:-18380}
source tools/env.sh
source tools/qemu-server.sh
[[ -x $rootfs/bin/wsos-acme ]] || fail "нет /bin/wsos-acme в rootfs"
ok() { echo "ok   $*"; }

MOCK_PORT=$((HOST_PORT + 50))
free_port "$MOCK_PORT"
http_port=$((HOST_PORT + 2))
tls_port=$((HOST_PORT + 3))
secrets=out/test-acme-secrets
keys=out/test-acme-ssh
mock=out/test-acme-mock
data=out/test-acme-data.img
manifest=out/test-acme.toml
ntp=$((HOST_PORT + 60))
mkdir -p out
{
    echo "ntp = [\"10.0.2.2:$ntp\", \"10.0.2.2:$((ntp + 1))\"]"
    manifest_ports manifests/acme.toml 18290 "$MOCK_PORT"
} >"$manifest"
rm -rf "$secrets" "$keys" "$mock" "$data"
mkdir -p "$secrets/program/acme" "$keys"
truncate -s 256M "$data"
python3 tools/acme-mock.py "$MOCK_PORT" "$mock" "$http_port" >"$mock.log" 2>&1 &
mock_pid=$!
clocks=()
say() { for i in 0 1; do echo "$1" >"$mock-ntp$i.new"; mv "$mock-ntp$i.new" "$mock-ntp$i"; done; } # СДВИГ|off
say 0
rm -f "$mock-reference"
for i in 0 1; do
    python3 -I tools/ntp-mock.py $((ntp + i)) "$mock-ntp$i" "$mock-reference" >"$mock-ntp$i.log" 2>&1 &
    clocks+=($!)
done
trap 'kill $mock_pid "${clocks[@]}" 2>/dev/null || true' EXIT
for ((i = 0; i < 50; i++)); do
    grep -qs ready "$mock/events" && break
    sleep 0.2
done
grep -qs ready "$mock/events" || { echo "FAIL acme: тестовый УЦ не запустился: $(cat "$mock.log")"; exit 1; }
cp "$mock/ca.pem" "$secrets/program/acme/acme_ca"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
cleanup() {
    rm -rf "$secrets" "$keys"
    kill $mock_pid "${clocks[@]}" 2>/dev/null || true
    kill $qemu 2>/dev/null || true
    wait $qemu 2>/dev/null || true
}
console() {
    timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@"
}
count() { grep -c "$1" "$mock/events" || true; }
# Отпечаток сертификата по SNI после проверки цепочки, имени и ключа P-384.
served() {
    local peer info
    peer=$(openssl s_client -connect "127.0.0.1:$tls_port" -servername "$1" -CAfile "$mock/ca.pem" -verify_return_error \
        -verify_hostname "$1" </dev/null 2>/dev/null) || return 1
    info=$(openssl x509 -noout -text <<<"$peer") || return 1
    grep -q 'ASN1 OID: secp384r1' <<<"$info" || return 1
    openssl x509 -noout -fingerprint -sha256 <<<"$peer" | cut -d= -f2
}

export ROOTFS=$rootfs SECRETS=$secrets MANIFEST=$manifest MEMORY=2G CPU=max TIMEOUT=300 \
    APP_PORT=80 TLS_PORT=443 DATA_DISK=$data
# Шаг меньше минуты клиента не будит.
RTC=$(date -u -d '-2 minutes' +%Y-%m-%dT%H:%M:%S) start_server acme
trap cleanup EXIT

wait_log "acme: shop: certificate installed" 240 ||
    fail "сертификат не выпущен: $(grep -a 'acme' "$log" | tail -6 | tr '\n' ' '); УЦ: $(tr '\n' ' ' <"$mock/events")"
log_has "acme: clock set: acme retries now" || fail "часы не переведены при первом выпуске"
sleep 5 # второй выпуск начался бы сразу после первого
[[ $(count badnonce) -ge 1 ]] || fail "badNonce не случился"
[[ $(count "validated shop.test") == 1 && $(count "validated www.shop.test") == 1 ]] || fail "HTTP-01: $(tr '\n' ' ' <"$mock/events")"
log_has "new account key in /data/acme/account.pk8" || fail "ключ учётной записи не на томе"
ok "выпуск: badNonce повторён, HTTP-01 для shop.test и www.shop.test через порт 80, ключ учётной записи на томе"

# Выпуск сертификата shop не ждёт, а к закрытому порту входная точка отвечает 502.
for port in 3000 3100; do
    wait_log "listening on port $port " 120 || fail "программа не слушает порт $port: $(grep -a 'apps:' "$log" | tail -4)"
done
fp1=""
for ((i = 0; i < 30; i++)); do
    if fp1=$(served shop.test) && [[ -n $fp1 ]]; then
        break
    fi
    sleep 1
done
[[ -n $fp1 ]] || fail "HTTPS shop.test: нет доверенного сертификата с ключом P-384"
[[ $(served www.shop.test) == "$fp1" ]] || fail "www.shop.test: другой сертификат"
out=$(curl --silent --max-time 10 --cacert "$mock/ca.pem" --resolve "shop.test:$tls_port:127.0.0.1" "https://shop.test:$tls_port/whoami") ||
    fail "HTTPS shop.test/whoami"
grep -q '"app":"shop"' <<<"$out" || fail "HTTPS shop.test: $out"
ok "HTTPS shop.test и www.shop.test — сертификат от УЦ с ключом P-384, ответ программы shop"

code=$(curl --silent --output /dev/null --write-out '%{http_code}' --max-time 10 -H "Host: shop.test" \
    "http://127.0.0.1:$http_port/.well-known/acme-challenge/nosuchtoken")
[[ $code == 404 ]] || fail "чужой токен у shop: $code (ждали 404 клиента ACME)"
code=$(curl --silent --output /dev/null --write-out '%{http_code}' --max-time 10 -H "Host: shop.test" "http://127.0.0.1:$http_port/x")
[[ $code == 308 ]] || fail "shop по HTTP: $code (ждали 308)"
out=$(curl --silent --max-time 10 -H "Host: blog.test" "http://127.0.0.1:$http_port/.well-known/acme-challenge/nosuchtoken")
[[ $out == "ok #"* ]] || fail "путь проверки у blog (без ACME): $out (ждали ответ программы blog)"
ok "путь проверки: чужой токен — 404 клиента, остальное у shop — 308, сервер без ACME — своей программе"

out=$(console tls)
grep -q "shop (shop.test www.shop.test), ssl_certificate acme" <<<"$out" || fail "tls: $out"
grep -q "volume (acme)" <<<"$out" || fail "tls: нет сертификата ACME: $out"
grep -q "acme shop: " <<<"$out" || fail "tls: нет итога ACME: $out"
out=$(console tls renew blog 2>&1) && fail "tls renew blog прошёл: $out"
grep -q 'no server blog with ssl_certificate = "acme"' <<<"$out" || fail "tls renew blog: $out"
out=$(console tls renew shop) || fail "tls renew shop: $out"
for ((i = 0; i < 90; i++)); do
    [[ $(count "issued shop.test") -ge 2 && $(grep -ac "acme: shop: certificate installed" "$log") -ge 2 ]] && break
    sleep 1
done
[[ $(count "issued shop.test") == 2 ]] || fail "tls renew: нового выпуска нет: $(tr '\n' ' ' <"$mock/events")"
[[ $(grep -ac "acme: shop: certificate installed" "$log") == 2 ]] || fail "tls renew: не поставлен: $(grep -a acme "$log" | tail -4)"
fp2=$(served shop.test) || fail "tls renew: нет доверенного сертификата с ключом P-384"
[[ -n $fp2 && $fp2 != "$fp1" ]] || fail "tls renew: сертификат не сменился ($fp1 → $fp2)"
[[ $(served www.shop.test) == "$fp2" ]] || fail "tls renew: www.shop.test не отдаёт новый сертификат"
[[ $(count "^account") == 1 ]] || fail "вторая учётная запись: $(tr '\n' ' ' <"$mock/events")"
ok "tls renew shop — новый сертификат, та же учётная запись; tls renew blog — отказ"
sleep 2 # запись на том

kill -9 $qemu
wait $qemu 2>/dev/null || true
cp "$log" "$log.boot1"
start_server acme
trap cleanup EXIT # start_server ставит свою ловушку: УЦ остался бы жить
wait_log "tls: shop: certificate from acme" 120 || wait_log "shop: certificate from acme" 5 ||
    fail "после перезагрузки сертификат не с тома: $(grep -a 'tls' "$log" | head -5 | tr '\n' ' ')"
fp3=""
for ((i = 0; i < 60; i++)); do
    if fp3=$(served shop.test) && [[ -n $fp3 ]]; then
        break
    fi
    sleep 1
done
[[ $fp3 == "$fp2" ]] || fail "после перезагрузки другой сертификат ($fp2 → $fp3)"
[[ $(served www.shop.test) == "$fp3" ]] || fail "после перезагрузки www.shop.test: другой сертификат"
wait_log "wsos-acme: HTTP-01 on" 60 || fail "клиент ACME не запустился"
sleep 3
[[ $(count "issued shop.test") == 2 ]] || fail "после перезагрузки выпуск заново: $(tr '\n' ' ' <"$mock/events")"
ok "после перезагрузки сертификат с тома, без нового выпуска"

# --- Предел сдач в сутки и перезагрузка -----------------------------------------
# Штатно: после трёх сбросов за час ядро не запускает программы.
again() {
    console reboot now </dev/null >/dev/null 2>&1 || true
    for ((i = 0; i < 120; i++)); do
        kill -0 $qemu 2>/dev/null || break
        sleep 1
    done
    kill -9 $qemu 2>/dev/null || true
    wait $qemu 2>/dev/null || true
    cp "$log" "$log.$1"
    start_server acme
    trap cleanup EXIT
}
out=$(console tls reset shop) || fail "tls reset shop: $out"
again reset1
wait_log "acme: shop: certificate installed" 240 || fail "третья сдача за сутки не принята: $(grep -a acme "$log" | tail -5 | tr '\n' ' ')"
[[ $(count "issued shop.test") == 3 ]] || fail "третий выпуск: $(tr '\n' ' ' <"$mock/events")"
sleep 2 # запись на том
out=$(console tls reset shop) || fail "второй tls reset shop: $out"
again reset2
wait_log "wsos-acme: HTTP-01 on" 60 || fail "клиент ACME не запустился"
sleep 15
[[ $(count "issued shop.test") == 3 ]] || fail "перезагрузка обнулила предел сдач: $(tr '\n' ' ' <"$mock/events")"
out=$(console tls)
grep -q "acme shop: next issue in 14[0-9][0-9] min" <<<"$out" || fail "tls не называет срок: $out"
ok "предел трёх сдач в сутки пережил перезагрузки, tls называет срок"

# --- Часы позади ----------------------------------------------------------------
console reboot now </dev/null >/dev/null 2>&1 || true
for ((i = 0; i < 120; i++)); do
    kill -0 $qemu 2>/dev/null || break
    sleep 1
done
kill -9 $qemu 2>/dev/null || true
wait $qemu 2>/dev/null || true
cp "$log" "$log.boot2"
rm -f "$data"
truncate -s 256M "$data"
say off
issued=$(count "issued shop.test")
RTC=$(date -u -d '-3 days' +%Y-%m-%dT%H:%M:%S) start_server acme
trap cleanup EXIT
wait_log "acme.*shop.*next try in" 120 || fail "часы позади, а отказа нет: $(grep -a acme "$log" | tail -5 | tr '\n' ' ')"
sleep 3
[[ $(count "issued shop.test") == "$issued" ]] || fail "часы позади, а сертификат выпущен"
say 0
# Подстройка по RTC через минуту — тоже шаг, но меньше секунды.
wait_log "clock stepped by 259[0-9]\{6\} ms" 300 || fail "часы не сверены: $(grep -a 'time: ' "$log" | tail -5 | tr '\n' ' ')"
wait_log "acme: clock set: acme retries now" 10 || fail "после сверки часов клиент не извещён"
wait_log "acme: shop: certificate installed" 180 ||
    fail "после сверки часов нет выпуска: $(grep -a acme "$log" | tail -5 | tr '\n' ' ')"
ok "часы на 3 дня позади: выпуск сорван, после сверки повторён сразу"

# --- Ключ учётной записи в копиях -----------------------------------------------
# Отложенный и недописанный ключ кладёт рядом загрузка архива; note — обычный
# файл той же области, он в копии остаётся.
account=.apps/acme/acme/account.pk8
work=out/test-acme-tar
rm -rf "$work"
mkdir -p "$work/x"
lacks() { # lacks АРХИВ — ключей учётной записи в нём нет
    tar -tf "$1" >"$work/names" || fail "архив не читается"
    grep "account\.pk8" "$work/names" && fail "ключ учётной записи ACME — в обычной копии"
    return 0
}
console volume export </dev/null >"$work/plain.tar" || fail "volume export"
lacks "$work/plain.tar"
console volume export --system </dev/null >"$work/system.tar" || fail "volume export --system"
tar -xf "$work/system.tar" -C "$work/x"
[[ -s $work/x/$account ]] || fail "с --system ключа учётной записи нет: $(tar -tf "$work/system.tar" | tr '\n' ' ')"
cp "$work/x/$account" "$work/x/$account.deactivated"
cp "$work/x/$account" "$work/x/$account.new"
echo note >"$work/x/.apps/acme/acme/note"
# Клиент, которого в манифесте уже нет: его область осталась на томе.
mkdir -p "$work/x/.apps/gone/acme"
cp "$work/x/$account" "$work/x/.apps/gone/acme/account.pk8"
tar --format=ustar -C "$work/x" -cf "$work/more.tar" .apps
out=$(console volume import --replace <"$work/more.tar") || fail "volume import: $out"
for ((i = 0; i < 120; i++)); do
    kill -0 $qemu 2>/dev/null || break
    sleep 1
done
kill -9 $qemu 2>/dev/null || true
wait $qemu 2>/dev/null || true
cp "$log" "$log.boot3"
start_server acme
trap cleanup EXIT
for ((i = 0; i < 60; i++)); do console version </dev/null >/dev/null 2>&1 && break; sleep 1; done
console volume export --system </dev/null >"$work/system.tar" || fail "volume export --system"
tar -tf "$work/system.tar" >"$work/names"
for name in "" .deactivated .new; do
    grep -qxF "$account$name" "$work/names" || fail "с --system нет account.pk8$name: $(tr '\n' ' ' <"$work/names")"
done
grep -qxF ".apps/gone/acme/account.pk8" "$work/names" || fail "с --system нет ключа убранного клиента"
console volume export </dev/null >"$work/plain.tar" || fail "volume export"
lacks "$work/plain.tar"
grep -qxF ".apps/acme/acme/note" "$work/names" || fail "в копии нет обычного файла клиента ACME"
rm -rf "$work"
ok "обычная копия тома: ключа учётной записи ACME, его отложенных копий и ключа убранного клиента нет, с --system — есть"

# --- Отказ ядра и перезагрузка --------------------------------------------------
# УЦ выпускает истёкшие. Часы после перезагрузки на 3 с позади: первая сверка —
# шаг, как почти при каждой загрузке (RTC идёт в целых секундах).
kill -9 $qemu 2>/dev/null || true
wait $qemu 2>/dev/null || true
cp "$log" "$log.boot4"
rm -f "$data"
truncate -s 256M "$data"
touch "$mock/expired"
issued=$(count "issued shop.test")
start_server acme
trap cleanup EXIT
wait_log "acme: shop: no new issue for 60 min (1 refused in a row)" 240 ||
    fail "истёкший сертификат не отвергнут: $(grep -a acme "$log" | tail -5 | tr '\n' ' ')"
rm -f "$mock/expired"
sleep 2 # запись на том
RTC=$(date -u -d '-3 seconds' +%Y-%m-%dT%H:%M:%S) again refused
wait_log "wsos-acme: HTTP-01 on" 60 || fail "клиент ACME не запустился"
wait_log "time: clock stepped by [1-5]\?[0-9]\{1,4\} ms" 300 || fail "часы не сверены: $(grep -a 'time: ' "$log" | tail -5 | tr '\n' ' ')"
sleep 15
[[ $(count "issued shop.test") == $((issued + 1)) ]] || fail "перезагрузка сняла паузу после отказа: $(tr '\n' ' ' <"$mock/events")"
out=$(console tls)
grep -q "acme shop: next issue in [1-6][0-9]* min" <<<"$out" || fail "tls не называет паузу после отказа: $out"
ok "пауза после отказа ядра пережила перезагрузку и подводку часов, tls называет срок"
