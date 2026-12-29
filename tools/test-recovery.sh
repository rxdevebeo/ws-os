#!/usr/bin/env bash
# Загрузка без сертификата TLS и защита от цикла перезагрузок
# (kernel/src/boot.rs, kernel/src/apps.rs) в QEMU, манифест manifests/tls.toml:
#   - без сертификата терминатор ждёт первого tls set, приложение работает;
#     после tls set — HTTPS;
#   - три загрузки подряд не прожили 5 минут (QEMU убит) — четвёртая в режиме
#     восстановления: программы не запущены, SSH-консоль работает, boot
#     показывает режим, метрика boot_recovery 1;
#   - boot clear запускает программы (HTTPS — с сертификатом с тома);
#   - без диска тома программы запускает только boot clear --no-volume;
#     следующая загрузка — первая попытка;
#   - новый образ считает попытки с нуля.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip recovery: нет $BUN"; exit 0; }
tls_bin=$(tools/tls-rs.sh) || { (($? == 3)) || { echo "FAIL recovery: userland/tls-rs не собирается"; exit 1; }; echo "skip recovery: зависимости tls-rs не в кэше cargo"; exit 0; }
rootfs=$(BUN=$BUN TLS_BIN=$tls_bin ROOTFS=${WSOS_TARGET_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/target}/rootfs-tls tools/bun-rootfs.sh)
source tools/env.sh
source tools/qemu-server.sh

secrets=out/test-recovery-secrets
keys=out/test-recovery-ssh
certs=out/test-recovery-certs
data=out/test-recovery-data.img
rm -rf "$secrets" "$keys" "$certs" "$data" out/test-recovery.log.boot*
mkdir -p "$secrets/audit" "$keys" "$certs"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj /CN=wsos.test \
    -addext subjectAltName=DNS:wsos.test -keyout "$certs/c.key" -out "$certs/c.pem" 2>/dev/null
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
python3 -c 'import secrets; print(secrets.token_hex(32))' >"$secrets/audit/key"
truncate -s 160M "$data"

export ROOTFS=$rootfs SECRETS=$secrets MANIFEST=manifests/tls.toml MEMORY=2G CPU=max TIMEOUT=300 APP_PORT=3000 TLS_PORT=443 DATA_DISK=$data
trap 'rm -rf "$secrets" "$keys"; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
app_port=$((HOST_PORT + 2))
tls_port=$((HOST_PORT + 3))
console() {
    timeout 200 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@"
}
https() {
    curl --silent --fail --max-time 10 --cacert "$certs/c.pem" --resolve "wsos.test:$tls_port:127.0.0.1" "https://wsos.test:$tls_port/" >/dev/null 2>&1
}
http_app() { curl --silent --fail --max-time 5 "http://127.0.0.1:$app_port/" >/dev/null 2>&1; }
retry() { # retry СЕКУНД КОМАНДА…
    local n=$1
    shift
    for ((i = 0; i < n; i++)); do
        "$@" && return 0
        sleep 1
    done
    return 1
}
wait_log() { retry "$2" grep -aq "$1" "$log"; }
n=0
boot() { # новая загрузка; прежний лог — в $log.bootN
    if [[ -n ${qemu:-} ]]; then
        kill $qemu
        wait $qemu 2>/dev/null || true
        cp "$log" "$log.boot$n"
    fi
    n=$((n + 1))
    start_server recovery
}

boot
wait_log "tls: no certificate (tls/cert.pem and tls/key.pem, volume): waiting for tls set" 60 || fail "нет ожидания сертификата: $(grep -a 'apps:\|tls' "$log" | tail -3)"
retry 60 http_app || fail "без сертификата приложение не работает"
https && fail "HTTPS без сертификата"
out=$(cat "$certs/c.pem" "$certs/c.key" | console tls set) || fail "tls set: $out"
retry 60 https || fail "после tls set нет HTTPS: $(grep -a 'tls' "$log" | tail -3)"
grep -q "TLS handshake checked" <<<"$out" || fail "tls set без проверки рукопожатием: $out"
echo "ok   без сертификата: терминатор ждал tls set, приложение работало; после tls set — HTTPS"

out=$(console boot </dev/null) || fail "boot: $out"
grep -q "unconfirmed boots: 1 " <<<"$out" || fail "boot: $out"
for attempt in 2 3; do
    boot
    wait_log "boot: attempt $attempt of this image" 60 || fail "загрузка $n: нет попытки $attempt: $(grep -a 'boot:' "$log" | tail -2)"
    retry 60 https || fail "загрузка $n: нет HTTPS"
done
echo "ok   загрузки 1–3 не подтверждены (QEMU убит раньше 5 минут): счётчик 1, 2, 3"

boot
wait_log "boot: WARNING: recovery mode: 3 boots in a row" 60 || fail "нет режима восстановления: $(grep -a 'boot:' "$log" | tail -2)"
out=$(console boot </dev/null) || fail "консоль в режиме восстановления: $out"
grep -q "RECOVERY MODE" <<<"$out" || fail "boot: $out"
[[ $(metric boot_recovery) == 1 ]] || fail "boot_recovery $(metric boot_recovery)"
sleep 5
http_app && fail "в режиме восстановления приложение запущено"
https && fail "в режиме восстановления терминатор запущен"
log_lacks "user: app\[" || fail "в режиме восстановления процесс app создан"
echo "ok   четвёртая загрузка — режим восстановления: программы не запущены, консоль работает, boot_recovery 1"

out=$(console boot clear </dev/null) || fail "boot clear: $out"
grep -q "programs started" <<<"$out" || fail "boot clear: $out"
retry 60 http_app || fail "после boot clear приложение не запустилось"
retry 60 https || fail "после boot clear нет HTTPS (сертификат с тома)"
[[ $(metric boot_recovery) == 0 ]] || fail "после boot clear boot_recovery $(metric boot_recovery)"
echo "ok   boot clear: программы запущены, HTTPS с сертификатом с тома"

boot
retry 60 https || fail "после boot clear следующая загрузка без HTTPS"
log_lacks "boot: attempt [0-9]* of this image" || fail "после boot clear счётчик не сброшен: $(grep -a 'boot:' "$log")"
boot
wait_log "boot: attempt 2 of this image" 60 || fail "нет попытки 2 после boot clear"
# Новый образ: другой раздел секретов — другой id контейнера.
echo new >"$secrets/marker"
boot
retry 60 https || fail "новый образ без HTTPS"
sleep 2
log_lacks "boot: attempt [0-9]* of this image" || fail "новый образ продолжил счёт: $(grep -a 'boot:' "$log")"
echo "ok   после boot clear счёт с 1; новый образ счёт начинает заново"

# Диска тома нет: программы ждут, и сказано, что карантина и правил с него нет.
DATA_DISK= boot
wait_log "boot: WARNING: recovery mode: volume = true, but the data volume is not mounted" 60 || fail "нет режима восстановления без тома: $(grep -a 'boot:' "$log" | tail -2)"
grep -q "quarantine, rules and login keys" <<<"$(console boot </dev/null)" || fail "boot без тома не говорит о карантине"
out=$(console boot clear </dev/null 2>&1) && fail "boot clear без --no-volume: $out"
grep -q "quarantine, rules and login keys" <<<"$out" || fail "отказ boot clear: $out"
http_app && fail "программы запущены без тома"
out=$(console boot clear --no-volume </dev/null) || fail "boot clear --no-volume: $out"
grep -q "programs started; quarantine, rules and login keys" <<<"$out" || fail "boot clear --no-volume: $out"
retry 60 http_app || fail "после boot clear --no-volume приложение не запустилось"
echo "ok   без тома: программы запускает только boot clear --no-volume, и он говорит, чего с тома не хватает"

grep -aq "audit: [0-9]* [0-9]* [0-9]* boot recovery mode: 3 boots in a row" "$log.boot4" || fail "нет записи режима восстановления в журнале"
grep -aq "audit: [0-9]* [0-9]* [0-9]* boot clear" "$log.boot4" || fail "нет записи boot clear в журнале"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
no_panic "$log" "$log".boot* || fail "ошибка в логе ядра"
echo "ok   recovery: режим и boot clear — в защищённом журнале"
