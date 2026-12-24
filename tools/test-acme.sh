#!/usr/bin/env bash
# ACME в QEMU (этап 14, kernel/src/acme.rs, userland/tls-rs/src/bin/wsos-acme.rs,
# manifests/acme.toml) против тестового УЦ на хосте (tools/acme-mock.py: JWS
# ES256, nonce, HTTP-01, CSR — как у настоящего; первый nonce отвергается):
#   - сертификатов в образе нет: wsos-acme выпускает shop.test и
#     www.shop.test, проверка HTTP-01 идёт через порт 80 ядра мимо
#     ssl_redirect, ядро ставит пакет (терминатор запускается с ним), HTTPS
#     отвечает сертификатом УЦ с ключом P-384 для обоих имён;
#   - чужой токен — 404 клиента, не редирект; у сервера без ACME путь
#     проверки идёт его программе;
#   - tls renew shop — новый сертификат с ключом P-384 для обоих имён;
#     tls renew blog — отказ (у blog нет ACME);
#   - после перезагрузки сертификат — с тома, нового выпуска нет, ключ
#     учётной записи сохранён в /data/acme.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip acme: нет $BUN"; exit 0; }
python3 -c "import cryptography" 2>/dev/null || { echo "skip acme: нет python3-cryptography"; exit 0; }
tls_bin=$(tools/tls-rs.sh) || { echo "skip acme: терминатор на Rust не собрался"; exit 0; }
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
manifest_ports manifests/acme.toml 18290 "$MOCK_PORT" >"$manifest"
rm -rf "$secrets" "$keys" "$mock" "$data"
mkdir -p "$secrets/program/acme" "$keys"
truncate -s 256M "$data"
python3 tools/acme-mock.py "$MOCK_PORT" "$mock" "$http_port" >"$mock.log" 2>&1 &
mock_pid=$!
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
    kill $mock_pid 2>/dev/null || true
    kill $qemu 2>/dev/null || true
    wait $qemu 2>/dev/null || true
}
console() {
    timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@"
}
wait_log() {
    for ((i = 0; i < $2; i++)); do
        grep -aq "$1" "$log" && return 0
        sleep 1
    done
    return 1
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
start_server acme
trap cleanup EXIT

wait_log "acme: shop: certificate installed" 240 ||
    fail "сертификат не выпущен: $(grep -a 'acme' "$log" | tail -6 | tr '\n' ' '); УЦ: $(tr '\n' ' ' <"$mock/events")"
[[ $(count badnonce) -ge 1 ]] || fail "badNonce не случился"
[[ $(count "validated shop.test") == 1 && $(count "validated www.shop.test") == 1 ]] || fail "HTTP-01: $(tr '\n' ' ' <"$mock/events")"
log_has "new account key in /data/acme/account.pk8" || fail "ключ учётной записи не на томе"
ok "выпуск: badNonce повторён, HTTP-01 для shop.test и www.shop.test через порт 80, ключ учётной записи на томе"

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
[[ $code == 301 ]] || fail "shop по HTTP: $code (ждали 301)"
out=$(curl --silent --max-time 10 -H "Host: blog.test" "http://127.0.0.1:$http_port/.well-known/acme-challenge/nosuchtoken")
[[ $out == "ok #"* ]] || fail "путь проверки у blog (без ACME): $out (ждали ответ программы blog)"
ok "путь проверки: чужой токен — 404 клиента, остальное у shop — 301, сервер без ACME — своей программе"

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
