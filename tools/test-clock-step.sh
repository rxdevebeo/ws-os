#!/usr/bin/env bash
# Шаг часов посреди работы (kernel/src/clock.rs, stepped) в QEMU: машина
# просыпается с неверным RTC, серверы времени (tools/ntp-mock.py) отвечают
# позже. То, что решено по прежнему времени, решается заново:
#   - сертификат TLS: при часах на 3 дня позади действует пакет образа, после
#     шага — пакет с тома (выпущен позже);
#   - X-WSOS-Deadline у программы — по новым часам;
#   - ключ со сроком: правка ключей при часах из будущего закрывает его после
#     возврата часов, правка при сверенных часах снова пускает, и это
#     переживает перезагрузку без серверов.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip clock-step: нет $BUN"; exit 0; }
tls_bin=$(tools/tls-rs.sh) || { (($? == 3)) || { echo "FAIL clock-step: userland/tls-rs не собирается"; exit 1; }; echo "skip clock-step: зависимости tls-rs не в кэше cargo"; exit 0; }
source tools/env.sh
rootfs=$(BUN=$BUN TLS_BIN=$tls_bin ROOTFS=$WSOS_TARGET_DIR/rootfs-tls tools/bun-rootfs.sh)
source tools/qemu-server.sh

work=out/test-clock-step
rm -rf "$work"
keys=$work/ssh secrets=$work/secrets certs=$work/certs
mkdir -p "$keys" "$secrets/tls" "$certs"
real=$(date +%s)
at() { date -u -d "@$((real + $1))" +"$2"; }
day=86400
cert() { # cert ИМЯ С ПО — самоподписанный P-256 для wsos.test, секунды от сейчас
    : >"$certs/index.txt"
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=wsos.test \
        -keyout "$certs/$1.key" -out "$certs/$1.csr" 2>/dev/null
    cat >"$certs/ca.cnf" <<CNF
[ca]
default_ca = d
[d]
database = $certs/index.txt
new_certs_dir = $certs
rand_serial = yes
default_md = sha256
policy = p
x509_extensions = e
[p]
commonName = supplied
[e]
subjectAltName = DNS:wsos.test
CNF
    openssl ca -batch -selfsign -notext -config "$certs/ca.cnf" -keyfile "$certs/$1.key" -in "$certs/$1.csr" \
        -startdate "$(at "$2" %Y%m%d%H%M%SZ)" -enddate "$(at "$3" %Y%m%d%H%M%SZ)" -out "$certs/$1.pem" 2>"$certs/$1.err" ||
        { cat "$certs/$1.err" >&2; exit 1; }
}
cert image $((-30 * day)) $((-day))
cert volume -7200 $((30 * day))
cp "$certs/image.pem" "$secrets/tls/cert.pem"
cp "$certs/image.key" "$secrets/tls/key.pem"
for k in host_ed25519 client ci other; do ssh-keygen -q -t ed25519 -N "" -C "$k" -f "$keys/$k"; done
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
truncate -s 160M "$work/data.img"
ntp=$((HOST_PORT + 50))
cat >"$work/m.toml" <<TOML
volume = true
ntp = ["10.0.2.2:$ntp", "10.0.2.2:$((ntp + 1))", "10.0.2.2:$((ntp + 2))"]
gateway_deadline_ms = 10000

[program.app]
command = ["/bin/bun", "/app/load.js"]
profile = "bun"
port = 3000

[program.tls]
command = ["/bin/wsos-tls"]
profile = "tls"
tls = true
seal = true
TOML
mocks=()
qemu=
cleanup() { kill $qemu "${mocks[@]}" 2>/dev/null || true; rm -rf "$keys" "$secrets" "$certs"; }
trap cleanup EXIT
say() { # say СДВИГ|off — что отвечают серверы времени
    for i in 0 1 2; do echo "$1" >"$work/ntp$i.new"; mv "$work/ntp$i.new" "$work/ntp$i"; done
}
say 0
for i in 0 1 2; do
    python3 -I tools/ntp-mock.py $((ntp + i)) "$work/ntp$i" "$work/reference" >"$work/ntp$i.log" 2>&1 &
    mocks+=($!)
done
export ROOTFS=$rootfs SECRETS=$secrets MANIFEST=$work/m.toml MEMORY=2G CPU=max TIMEOUT=600 APP_PORT=3000 TLS_PORT=443 DATA_DISK=$work/data.img
app=http://127.0.0.1:$((HOST_PORT + 2))
as() { # as КЛЮЧ КОМАНДА...
    local key=$1
    shift
    timeout 200 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/$key" wsos@127.0.0.1 "$@"
}
boot() { # boot СДВИГ_RTC_С
    if [[ -n $qemu ]]; then
        # Штатно: обрыв — аварийная загрузка, три за час — режим восстановления.
        as client reboot now </dev/null >/dev/null 2>&1 || true
        for ((i = 0; i < 120; i++)); do
            kill -0 "$qemu" 2>/dev/null || break
            sleep 1
        done
        kill -0 "$qemu" 2>/dev/null && fail "машина не остановилась"
        wait "$qemu" 2>/dev/null || true
        cp "$log" "$log.boot$((n))"
    fi
    n=$((${n:-0} + 1))
    RTC=$(date -u -d "@$(($(date +%s) + $1))" +%Y-%m-%dT%H:%M:%S) start_server clock-step out/test-clock-step.img
    trap cleanup EXIT
    for ((i = 0; i < 180; i++)); do
        if curl --silent --fail --max-time 5 "$app/" >/dev/null; then
            # Иначе четыре короткие загрузки подряд — режим восстановления.
            as client boot confirm </dev/null >/dev/null || fail "boot confirm"
            return
        fi
        sleep 1
    done
    fail "приложение не отвечает"
}
serves() { # serves ИМЯ — терминатор отдаёт этот сертификат (срок не важен)
    local want got i
    want=$(openssl x509 -in "$certs/$1.pem" -noout -fingerprint -sha256)
    for ((i = 0; i < 60; i++)); do
        got=$(timeout 20 openssl s_client -connect "127.0.0.1:$((HOST_PORT + 3))" -servername wsos.test </dev/null 2>/dev/null |
            openssl x509 -noout -fingerprint -sha256 2>/dev/null || true)
        [[ $got == "$want" ]] && return
        sleep 1
    done
    return 1
}
# Сколько секунд от настоящего времени до срока, который видит программа.
deadline_in() {
    curl --silent --fail --max-time 10 "$app/headers" |
        python3 -c 'import json,sys,time; print(round(int(json.load(sys.stdin)["x-wsos-deadline"]) / 1000 - time.time()))'
}

WSOS_TEST_ROUTES=1 WSOS_TRUST_GATEWAY=1 OUT=out/test-clock-step.img tools/build.sh >"$work/build.log" 2>&1 || { tail -20 "$work/build.log"; exit 1; }
boot 0
out=$(cat "$certs/volume.pem" "$certs/volume.key" | as client tls set) || fail "tls set: $out"
serves volume || fail "после tls set отдаётся не новый сертификат"
echo "ok   часы верны: сертификат с тома"

say off
boot $((-3 * day))
serves image || fail "часы на 3 дня позади: действует не пакет образа"
left=$(deadline_in)
((left < -2 * day)) || fail "часы на 3 дня позади, а срок у программы через $left с"
say 0
log_has "clock stepped by" 300 || fail "часы не переведены"
log_has "tls: clock set" 30 || fail "сертификат после шага не выбран заново"
serves volume || fail "после шага часов отдаётся не пакет с тома"
for ((i = 0; i < 20; i++)); do
    left=$(deadline_in)
    ((left >= -5 && left <= 30)) && break
    sleep 1
done
((left >= -5 && left <= 30)) || fail "после шага часов срок у программы через $left с"
echo "ok   шаг на 3 дня вперёд: сертификат с тома, срок у программы через $left с"

say off
boot $((40 * day))
as client key add "can=status expires=90d $(cat "$keys/ci.pub")" </dev/null >/dev/null || fail "key add"
as ci status </dev/null >/dev/null || fail "ключ со сроком не пущен сразу"
boot 0
as ci status </dev/null >/dev/null 2>&1 && fail "часы раньше последней правки ключей, а ключ со сроком пущен"
say 0
for ((i = 0; i < 300; i++)); do
    # Состояние часов — в ответе команды time.
    grep -q "^synced with" <<<"$(as client time </dev/null)" && break
    sleep 1
done
((i < 300)) || fail "часы не сверены: $(as client time </dev/null)"
as client key add "$(cat "$keys/other.pub")" </dev/null >/dev/null || fail "key add при сверенных часах"
as ci status </dev/null >/dev/null || fail "правка при сверенных часах не вернула ключ со сроком: $(as client keys </dev/null)"
say off
boot 0
as ci status </dev/null >/dev/null || fail "после перезагрузки ключ со сроком снова закрыт"
echo "ok   ключ со сроком: время правки из будущего исправлено сверенными часами"
echo "ok   clock-step"
