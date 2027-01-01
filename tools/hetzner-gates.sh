#!/usr/bin/env bash
# Сколько стоят проверки входной точки: csrf_protection, session_cookies и
# auth_request против того же сайта без них (tools/bench/gates.toml). Один сервер
# Hetzner Cloud с WS-OS и генератор с wrk, запросы по HTTPS.
#
#   tools/hetzner-gates.sh all    up, run и down (down — и при ошибке)
#   tools/hetzner-gates.sh up     сервер, образ и генератор
#   tools/hetzner-gates.sh run    замеры и таблица, out/hetzner-gates/result.jsonl
#   tools/hetzner-gates.sh down   удалить всё, что создал сценарий
#
#   TYPES          тип сервера (ccx13 — 2 выделенных ядра)
#   ROUNDS, EACH   повторов (6) и секунд на замер (8)
# Ресурсы помечены wsos=gates и wsos=gatesgen; сценарий трогает только их. Платно:
# около 0,1 € в час. `down` обязателен. Остальное — как у tools/hetzner-recovery.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
export PROFILE=${PROFILE:-release}
TYPES=${TYPES:-ccx13} ROUNDS=${ROUNDS:-6} EACH=${EACH:-8}
[[ $ROUNDS =~ ^[0-9]+$ && $EACH =~ ^[0-9]+$ ]] || { echo "ROUNDS или EACH — не число" >&2; exit 2; }
stand=gates app_js=load.js app_manifest=tools/bench/gates.toml app_probe=/ disks=0
source tools/hetzner-stand.sh
sites="plain.test again.test csrf.test cookie.test auth.test"
app() { curl --silent --show-error --fail-with-body --max-time "${2:-60}" --cacert "$work/cert.pem" --resolve "plain.test:443:$ip" "https://plain.test$1"; }
opts=(-F /dev/null -i "$SSH_KEY" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=accept-new
    -o UserKnownHostsFile="$work/known" -o LogLevel=ERROR -o ConnectTimeout=10 -o ServerAliveInterval=15)
gens() { hapi GET "/servers?label_selector=wsos%3Dgatesgen" | field "' '.join(str(s['id']) + '=' + s['public_net']['ipv4']['ip'] for s in d['servers'])"; }
on_gen() { ssh "${opts[@]}" "root@$gen_ip" "$@"; }

eval "stand_$(declare -f up)"
eval "stand_$(declare -f down)"
up() {
    [[ -z $(gens) ]] || die "генератор уже есть: сначала down"
    rm -f "$work/known"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 7 -subj /CN=gates \
        -addext "subjectAltName=DNS:${sites// /,DNS:}" -keyout "$work/key.pem" -out "$work/cert.pem" 2>/dev/null
    export WSOS_TLS_CERT=$work/cert.pem WSOS_TLS_KEY=$work/key.pem
    stand_up
    local key fp t id=
    fp=$(ssh-keygen -E md5 -lf "$SSH_KEY" | cut -d' ' -f2 | sed 's/^MD5://')
    key=$(hapi GET /ssh_keys | python3 -I -c "import json,sys; print(next(k['id'] for k in json.load(sys.stdin)['ssh_keys'] if k['fingerprint'] == sys.argv[1]))" "$fp")
    for t in ccx13 cpx32 cpx22 cx33; do
        id=$(hapi POST /servers "{\"name\":\"wsos-gates-gen\",\"server_type\":\"$t\",\"location\":\"$LOCATION\",\"image\":\"ubuntu-24.04\",\"ssh_keys\":[$key],\"labels\":{\"wsos\":\"gatesgen\"}}" 2>/dev/null | field "d['server']['id']" 2>/dev/null) && break
    done
    [[ -n $id ]] || die "генератор не создан"
    gen_ip=$(gens) gen_ip=${gen_ip#*=}
    for _ in $(seq 60); do on_gen true 2>/dev/null && break; sleep 5; done
    on_gen "cloud-init status --wait >/dev/null; echo '$ip $sites' >>/etc/hosts; export DEBIAN_FRONTEND=noninteractive; apt-get -qq update && apt-get -qq install -y wrk >/dev/null"
    say "генератор $id ($t)"
}
run() {
    ip=$(address) gen_ip=$(gens) gen_ip=${gen_ip#*=}
    [[ -n $gen_ip ]] || die "нет генератора: сначала up"
    local s
    for s in $sites; do # сайт с проверкой отвечает, а проверка действует
        on_gen "curl -sfk -H 'Cookie: who=anna' https://$s/ -o /dev/null" || die "$s не отвечает"
    done
    [[ $(on_gen "curl -sk -o /dev/null -w '%{http_code}' https://auth.test/") == 302 ]] || die "auth.test открыт без входа"
    [[ $(on_gen "curl -sk -o /dev/null -w '%{http_code}' -H 'Sec-Fetch-Site: cross-site' -d a=b https://csrf.test/sink") == 403 ]] || die "csrf.test принял чужую форму"
    [[ $(on_gen "curl -sk -H 'Cookie: __Host-sid=1' https://cookie.test/session/") == sid=1 ]] || die "cookie.test не переименовал cookie"
    scp "${opts[@]}" -q tools/bench/gates.py "root@$gen_ip:/root/"
    on_gen "rm -f result.jsonl; python3 -I gates.py $ROUNDS $EACH result.jsonl"
    scp "${opts[@]}" -q "root@$gen_ip:/root/result.jsonl" "$work/result.jsonl"
    console metrics >"$work/metrics.txt"
    console log 200 >"$work/log.txt" || true
    ! grep -a "EXCEPTION\|panicked" "$work/log.txt" || die "ошибка в логе ядра"
    python3 -I tools/bench/gates.py table "$work/result.jsonl"
}
down() {
    local g found rc=0
    found=$(gens) || { echo "ВНИМАНИЕ: список генераторов не получен — проверьте Hetzner Console" >&2; rc=1; }
    for g in $found; do hapi DELETE "/servers/${g%%=*}" >/dev/null && echo "удалён генератор ${g%%=*}"; done
    stand_down || rc=1
    return $rc
}

case ${1:-} in
up | run | down) "$1" ;;
all)
    trap down EXIT
    up
    run
    ;;
*) sed -n '1d;/^#/!q;p' "$0"; exit 2 ;;
esac
