#!/usr/bin/env bash
# Сертификат TLS во время работы (kernel/src/tls.rs, manifests/tls.toml) в
# QEMU, без нового образа:
#   - tls set: новый пакет со stdin, терминатор перечитал набор по SIGHUP,
#     клиенты видят новый сертификат;
#   - ключ не от сертификата: терминатор пропустил запись, ядро вернуло
#     прежний пакет; пакет без ключа отклоняется сразу;
#   - после перезагрузки действует пакет с тома (выпущен позже образа);
#   - tls reset — снова сертификат образа;
#   - срок — в метрике tls_cert_not_after, смены — в защищённом журнале.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip tls-set: нет $BUN"; exit 0; }
tls_bin=$(tools/tls-rs.sh) || { (($? == 3)) || { echo "FAIL tls-set: userland/tls-rs не собирается"; exit 1; }; echo "skip tls-set: зависимости tls-rs не в кэше cargo"; exit 0; }
rootfs=$(BUN=$BUN TLS_BIN=$tls_bin ROOTFS=${WSOS_TARGET_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/target}/rootfs-tls tools/bun-rootfs.sh)
source tools/env.sh
source tools/qemu-server.sh

secrets=out/test-tls-set-secrets
keys=out/test-tls-set-ssh
certs=out/test-tls-set-certs
data=out/test-tls-set-data.img
rm -rf "$secrets" "$keys" "$certs" "$data"
mkdir -p "$secrets/tls" "$secrets/audit" "$keys" "$certs"
cert() { # cert ИМЯ ДНЕЙ — самоподписанный P-256 для wsos.test
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days "$2" -subj /CN=wsos.test \
        -addext subjectAltName=DNS:wsos.test -keyout "$certs/$1.key" -out "$certs/$1.pem" 2>/dev/null
}
cert image 2
cert renewed 90
cert other 30
cp "$certs/image.pem" "$secrets/tls/cert.pem"
cp "$certs/image.key" "$secrets/tls/key.pem"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
audit_key=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
echo "$audit_key" >"$secrets/audit/key"
truncate -s 160M "$data"

export ROOTFS=$rootfs SECRETS=$secrets MANIFEST=manifests/tls.toml MEMORY=2G CPU=max TIMEOUT=300 APP_PORT=3000 TLS_PORT=443 DATA_DISK=$data
trap 'rm -rf "$secrets" "$keys"; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
tls_port=$((HOST_PORT + 3))
console() {
    timeout 200 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@"
}
# https ИМЯ — запрос с проверкой сертификатом ИМЯ.
https() {
    curl --silent --fail --max-time 10 --cacert "$certs/$1.pem" --resolve "wsos.test:$tls_port:127.0.0.1" "https://wsos.test:$tls_port/" >/dev/null 2>&1
}
wait_https() {
    for ((i = 0; i < 60; i++)); do
        https "$1" && return 0
        sleep 1
    done
    return 1
}
wait_log() {
    for ((i = 0; i < $2; i++)); do
        grep -aq "$1" "$log" && return 0
        sleep 1
    done
    return 1
}
not_after() { date -d "$(openssl x509 -in "$certs/$1.pem" -noout -enddate | cut -d= -f2)" +%s; }
reboot() {
    log_settled
    kill $qemu
    wait $qemu 2>/dev/null || true
    cp "$log" "$log.boot$1"
    start_server tls-set
}

start_server tls-set
wait_https image || fail "HTTPS с сертификатом образа: $(grep -a 'tls' "$log" | tail -3)"
out=$(console tls </dev/null) || fail "tls: $out"
grep -q "^  \* image   wsos.test until" <<<"$out" || fail "tls: $out"
echo "ok   сертификат образа: $(sed -n 2p <<<"$out" | sed 's/^ *//')"

out=$(cat "$certs/renewed.pem" | console tls set) && fail "пакет без ключа принят: $out"
grep -q "exactly one PRIVATE KEY" <<<"$out" || fail "нет причины отказа: $out"
out=$(cat "$certs/renewed.pem" "$certs/renewed.key" | console tls set) || fail "tls set: $out"
grep -q "tls reloaded it" <<<"$out" || fail "tls set: $out"
grep -q "saved on the data volume" <<<"$out" || fail "tls set: $out"
# Ядро само проверило рукопожатием TLS 1.2, что терминатор после SIGHUP отдаёт
# именно этот сертификат (kernel/src/tls.rs, handshake).
grep -q "TLS handshake checked: the terminator serves this certificate" <<<"$out" || fail "нет проверки рукопожатием: $out"
wait_https renewed || fail "после tls set клиенты не видят нового сертификата"
https image && fail "после tls set действует старый сертификат"
metric=$(curl --silent --max-time 5 "http://127.0.0.1:$HOST_PORT/metrics" | awk '$1 == "tls_cert_not_after" {print $2}')
[[ $metric == "$(not_after renewed)" ]] || fail "tls_cert_not_after $metric, ожидалось $(not_after renewed)"
echo "ok   tls set: терминатор перечитал набор по SIGHUP (проверено рукопожатием ядра), tls_cert_not_after $metric"

out=$(cat "$certs/other.pem" "$certs/renewed.key" | console tls set) && fail "пакет с чужим ключом принят: $out"
grep -q "does not belong to the certificate" <<<"$out" || fail "чужой ключ: нет причины отказа: $out"
out=$(cat "$certs/renewed.pem" "$certs/other.key" | console tls set) && fail "чужой ключ к действующему сертификату принят: $out"
grep -q "does not belong to the certificate" <<<"$out" || fail "чужой ключ к действующему: нет причины отказа: $out"
# Ключ без открытой части сверяет только терминатор.
openssl ec -in "$certs/renewed.key" -no_public -out "$certs/nopub.key" 2>/dev/null
out=$(cat "$certs/other.pem" "$certs/nopub.key" | console tls set) && fail "чужой ключ без открытой части принят: $out"
grep -q "previous certificate is in effect again" <<<"$out" || fail "нет возврата прежнего: $out"
out=$(cat "$certs/renewed.pem" "$certs/nopub.key" | console tls set) && fail "прежний сертификат с непроверенным ключом принят: $out"
wait_https renewed || fail "после отказа не действует прежний сертификат"
echo "ok   ключ не от сертификата отклонён, прежний сертификат действует"

# Смены по одной: вторая, пришедшая во время первой, отклоняется, а не
# перезагружает терминатор наперебой. Первая — с чужим ключом: она ждёт
# нового сертификата в рукопожатии (10 с) и откатывается, вторая успевает
# прийти во время неё.
cat "$certs/other.pem" "$certs/nopub.key" | console tls set >"$certs/first.out" 2>&1 &
first=$!
sleep 3
out=$(cat "$certs/renewed.pem" "$certs/renewed.key" | console tls set) && fail "вторая tls set во время первой принята: $out"
grep -q "in progress" <<<"$out" || fail "нет причины отказа второй tls set: $out"
wait $first && fail "первая tls set с чужим ключом принята: $(cat "$certs/first.out")"
grep -q "previous certificate is in effect again" "$certs/first.out" || fail "первая tls set: $(cat "$certs/first.out")"
wait_https renewed || fail "после двух tls set не действует сертификат"
echo "ok   tls set по одной: вторая во время первой отклонена"

wait_log "audit: [0-9]* [0-9]* [0-9]* tls common: set refused" 30 || fail "нет записи об отказе в журнале"
reboot 1
wait_https renewed || fail "после перезагрузки не действует сертификат с тома: $(grep -a 'tls:' "$log" | head -3)"
log_has "tls: common: certificate from console: wsos.test until" || fail "нет строки о сертификате с тома"
echo "ok   после перезагрузки — сертификат с тома"

out=$(console tls reset </dev/null) || fail "tls reset: $out"
wait_https image || fail "после tls reset не действует сертификат образа"
wait_log "audit: [0-9]* [0-9]* [0-9]* tls common: reset to the image certificate" 30 || fail "нет записи tls reset в журнале"
reboot 2
wait_https image || fail "после tls reset и перезагрузки не сертификат образа"
echo "ok   tls reset: снова сертификат образа (и после перезагрузки)"

for log_file in "$log.boot1" "$log.boot2" "$log"; do
    python3 -I tools/audit-verify.py "$audit_key" "$log_file" >/dev/null || fail "цепочка журнала $log_file"
done
grep -aq "audit: [0-9]* [0-9]* [0-9]* tls common: set wsos.test until" "$log.boot1" || fail "нет записи tls set в журнале"
grep -aq "audit: [0-9]* [0-9]* [0-9]* tls common: set refused" "$log.boot1" || fail "нет записи об отказе в журнале"
grep -aq "audit: [0-9]* [0-9]* [0-9]* tls common: reset to the image certificate" "$log.boot2" || fail "нет записи tls reset в журнале"
# Блокировки ядра после смен сертификата, перезагрузок, SSH, тома и журнала
# (kernel/src/sync.rs): порядок захвата без инверсий, ожиданий нет (ядро одно).
locks=$(console locks </dev/null) || fail "locks: $locks"
grep -q "^lock order inversions: 0$" <<<"$locks" || fail "инверсии порядка блокировок: $(console locks order </dev/null)"
awk 'NR > 1 && !/^lock order/ && $(NF-3) != 0 { bad = 1 } END { exit bad }' <<<"$locks" || fail "ожидание занятого лока на одном ядре: $locks"
console locks order </dev/null >"$certs/locks-order.txt" || true
echo "ok   блокировки: инверсий порядка нет, ожиданий нет; дольше всех держится $(sed -n 2p <<<"$locks" | awk '{ n = $1; for (i = 2; i <= NF - 5; i++) n = n " " $i; print n " (наибольшее удержание " $NF " мкс)" }')"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
no_panic "$log" "$log.boot1" "$log.boot2" || fail "ошибка в логе ядра"
echo "ok   tls: смены — в защищённом журнале, цепочка цела"
