#!/usr/bin/env bash
# Приёмка выкатки без перезагрузки (очередь 4 плана) на сервере Hetzner Cloud:
# сколько проходит от правки app.js до ответа новой версии и от отката до
# ответа прежней, и теряет ли что-нибудь wrk в это время.
#
#   tools/hetzner-swap.sh all    up, run и down (down — и при ошибке)
#   tools/hetzner-swap.sh up     сервер WS-OS с двумя пустыми дисками (том и
#                                слоты выпусков) и генератор нагрузки
#   tools/hetzner-swap.sh run    ROUNDS раз (3): wsos deploy --live правленого
#                                app.js и wsos rollback под wrk
#   tools/hetzner-swap.sh down   удалить всё, что создал сценарий
#
# Время считается здесь, с отправкой выпуска по сети. Ресурсы помечены
# wsos=swap; сценарий трогает только их. Платно: два сервера и два диска по
# 10 ГБ, меньше 0,1 € за прогон. `down` обязателен.
#   HETZNER_API_TOKEN, SSH_KEY, LOCATION  как у tools/hetzner-recovery.sh
#   CONNS                                 соединений wrk (32)
set -euo pipefail
cd "$(dirname "$0")/.."
[[ -n ${HETZNER_API_TOKEN:-} || ! -f .env ]] || HETZNER_API_TOKEN=$(sed -n 's/^[[:space:]]*\(export[[:space:]]\+\)\?HETZNER_API_TOKEN=["'\'']\?\([A-Za-z0-9]*\)["'\'']\?[[:space:]]*$/\2/p' .env | tail -n 1)
[[ -n ${HETZNER_API_TOKEN:-} ]] || { echo "нет HETZNER_API_TOKEN" >&2; exit 1; }
export HETZNER_API_TOKEN
export SSH_KEY=${SSH_KEY:-$HOME/.ssh/hetzner}
LOCATION=${LOCATION:-hel1}
TYPES=${TYPES:-"cx23 cx33 cpx22"}
ROUNDS=${ROUNDS:-3}
CONNS=${CONNS:-32}
label=wsos%3Dswap
work=$PWD/out/hetzner-swap
mkdir -p "$work"

hapi() {
    curl --silent --show-error --fail-with-body -X "$1" -H @<(printf 'Authorization: Bearer %s\n' "$HETZNER_API_TOKEN") \
        -H "Content-Type: application/json" ${3:+--data "$3"} "https://api.hetzner.cloud/v1$2"
}
field() { python3 -I -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
ids() { hapi GET "/$1?label_selector=$label&per_page=50" | field "' '.join(str(x['id']) for x in d['$1'])"; }
address() { hapi GET "/servers?label_selector=$label" | field "next(s['public_net']['ipv4']['ip'] for s in d['servers'] if s['name'] == 'wsos-swap-$1')"; }
say() { echo "[$(date +%T)] $*"; }
die() { echo "FAIL hetzner-swap: $*" >&2; exit 1; }
[[ $LOCATION =~ ^[a-z0-9-]+$ && $ROUNDS =~ ^[0-9]+$ && $CONNS =~ ^[0-9]+$ ]] || die "LOCATION, ROUNDS или CONNS"
for t in $TYPES; do [[ $t =~ ^[a-z0-9-]+$ ]] || die "TYPES: имена типов серверов"; done

create_server() { # create_server ИМЯ → id
    local fp key t out id
    fp=$(ssh-keygen -E md5 -lf "$SSH_KEY" | cut -d' ' -f2 | sed 's/^MD5://')
    key=$(hapi GET /ssh_keys | python3 -I -c "import json,sys; print(next(k['id'] for k in json.load(sys.stdin)['ssh_keys'] if k['fingerprint'] == sys.argv[1]))" "$fp")
    for t in $TYPES; do
        out=$(hapi POST /servers "{\"name\":\"wsos-swap-$1\",\"server_type\":\"$t\",\"location\":\"$LOCATION\",\"image\":\"ubuntu-24.04\",\"ssh_keys\":[$key],\"labels\":{\"wsos\":\"swap\"}}" 2>/dev/null) || continue
        id=$(field "d['server']['id']" <<<"$out")
        for _ in $(seq 120); do
            [[ $(hapi GET "/servers/$id" | field "d['server']['status'] + str(d['server']['locked'])") == runningFalse ]] && { echo "$id"; return 0; }
            sleep 1
        done
        break
    done
    die "сервер $1 не создан"
}

export WSOS_SSH_DIR=$work/ssh WSOS_SECRETS_DIR=$work/secrets
export WSOS_SSH_KEY=$work/ssh/client WSOS_KNOWN_HOSTS=$work/ssh/known_hosts
gen() { ssh -F /dev/null -o ServerAliveInterval=15 -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$work/gen_known_hosts" -o LogLevel=ERROR -o BatchMode=yes -i "$SSH_KEY" "root@$gen_ip" "$@"; }
console() { timeout 120 ssh -F /dev/null -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$WSOS_KNOWN_HOSTS" -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$WSOS_SSH_KEY" "wsos@$ip" "$@"; }
version() { curl --silent --max-time 2 "http://$ip:3000/" || true; }
wait_version() { # wait_version ВЕРСИЯ СЕКУНД
    for ((i = 0; i < $2 * 10; i++)); do
        [[ $(version) == "$1" ]] && return 0
        sleep .1
    done
    die "нет версии $1: $(version)"
}

write_app() { # write_app ВЕРСИЯ
    mkdir -p "$work/app"
    printf 'const VERSION = "%s";\nBun.serve({ port: process.env.PORT, fetch() { return new Response(VERSION); } });\n' "$1" >"$work/app/app.js"
}
deploy() { tools/wsos deploy "wsos@$ip" --untested --manifest "$work/wsos.toml" --base "$base" --app "$work/app" --key "$work/release" "$@"; }
load_state() {
    ip=$(address wsos) && gen_ip=$(address gen) || die "нет стенда: сначала up"
    base=$(<"$work/base")
}

up() {
    # Стенды, забытые прежними прогонами: платные.
    HETZNER_API_TOKEN=$HETZNER_API_TOKEN python3 -I tools/hetzner-sweep.py delete --hours "${HETZNER_SWEEP_HOURS:-6}" ||
        echo "ВНИМАНИЕ: уборка забытых стендов не удалась" >&2
    [[ -z $(ids servers)$(ids volumes) ]] || die "стенд уже есть: сначала down"
    rm -rf "${work:?}"/{ssh,secrets,gen_known_hosts,release,release.pub}
    mkdir -p "$WSOS_SSH_DIR" "$WSOS_SECRETS_DIR/release"
    ssh-keygen -q -t ed25519 -N '' -f "$WSOS_SSH_DIR/host_ed25519"
    ssh-keygen -q -t ed25519 -N '' -f "$WSOS_SSH_DIR/client"
    cp "$WSOS_SSH_DIR/client.pub" "$WSOS_SSH_DIR/authorized_keys"
    echo "* $(cut -d' ' -f1,2 "$WSOS_SSH_DIR/host_ed25519.pub")" >"$WSOS_KNOWN_HOSTS"
    ssh-keygen -q -t ed25519 -N '' -f "$work/release"
    cp "$work/release.pub" "$WSOS_SECRETS_DIR/release/ed25519.pub"
    cat >"$work/wsos.toml" <<'EOF'
volume = true
gateway_rate_per_ip = 1000000
gateway_burst_per_ip = 2000000
gateway_conns_per_ip = 64

[program.app]
command = ["/bin/bun", "/app/app.js"]
profile = "bun"
port = 3000
instances = 2
EOF
    # Образ запускает любую программу того же порта: app.js приезжает выпуском.
    sed 's|/app/app.js|/app/volume.js|; s|^instances.*||' "$work/wsos.toml" >"$work/image.toml"
    local rootfs server k
    rootfs=$(tools/bun-rootfs.sh)
    { read -r base; read -r _; } < <(tools/rootfs-layers.sh "$rootfs")
    echo "$base" >"$work/base"
    server=$(create_server wsos)
    create_server gen >/dev/null
    say "серверы созданы"
    for k in data releases; do
        hapi POST /volumes "{\"name\":\"wsos-swap-$k-$(date +%s)\",\"size\":10,\"server\":$server,\"automount\":false,\"labels\":{\"wsos\":\"swap\"}}" >/dev/null || die "диск $k"
    done
    load_state
    for _ in $(seq 60); do gen true 2>/dev/null && break; sleep 2; done
    gen "apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y wrk >/dev/null" || die "wrk не установлен"
    tools/hetzner.sh rescue "$ip" | sed 's/^/    /'
    # Стенд на минуты, ключи одноразовые: ключ rescue — без сверки.
    echo "$ip" | RESCUE_TOFU=1 BUN=1 APP=volume.js MANIFEST=$work/image.toml tools/hetzner.sh deploy "$ip" server bios | sed 's/^/    /'
    for _ in $(seq 300); do curl --silent --fail --max-time 2 "http://$ip:3000/volume" >/dev/null && break; sleep 1; done
    console release </dev/null
    # Первый выпуск меняет и сайт образа: он идёт через перезагрузку.
    write_app v0
    deploy
    wait_version v0 300
    console release confirm </dev/null
    say "первый выпуск на месте"
}

# Сервер удалят вместе с причиной отказа: лог — сразу сюда.
server_log() {
    local c
    for c in log ps status; do
        echo "--- $c"
        console "$c" </dev/null | tail -n 80 || true
    done
}
ms() { echo $(($(date +%s%N) / 1000000)); }
run() {
    load_state
    local n t0 change back seconds=75 bad
    for ((n = 1; n <= ROUNDS; n++)); do
        gen "wrk -t2 -c$CONNS -d${seconds}s --latency http://$ip:3000/" >"$work/wrk.$n" 2>&1 &
        local wrk=$!
        sleep 5
        write_app "v$n"
        t0=$(ms)
        deploy --live >"$work/deploy.$n" 2>&1 || { cat "$work/deploy.$n"; server_log; die "deploy"; }
        wait_version "v$n" 60
        change=$(($(ms) - t0))
        sleep 5
        t0=$(ms)
        tools/wsos rollback "wsos@$ip" >"$work/rollback.$n" 2>&1 || { cat "$work/rollback.$n"; server_log; die "rollback"; }
        wait_version v0 60
        back=$(($(ms) - t0))
        kill -0 $wrk 2>/dev/null || die "wrk закончил раньше отката: мало $seconds с"
        wait $wrk || die "wrk: $(cat "$work/wrk.$n")"
        bad=$(grep -E "Socket errors|Non-2xx" "$work/wrk.$n" || true)
        echo "прогон $n: правка -> новая версия $change мс, откат $back мс, $(grep "Requests/sec" "$work/wrk.$n" | tr -s ' '), ${bad:-ошибок нет}"
        ((change < 30000 && back < 5000)) && [[ -z $bad ]] || failed=1
    done
    [[ -z ${failed:-} ]] || die "приёмка не пройдена"
    echo "ok   hetzner-swap: правка меньше 30 с, откат меньше 5 с, у wrk ни одной ошибки"
}

down() {
    local id left
    for id in $(ids servers); do hapi DELETE "/servers/$id" >/dev/null && echo "удалён сервер $id"; done
    for _ in $(seq 24); do
        for id in $(ids volumes); do hapi DELETE "/volumes/$id" >/dev/null 2>&1 && echo "удалён диск $id"; done
        left=$(ids servers)$(ids volumes)
        [[ -n $left ]] || return 0
        sleep 5
    done
    echo "ВНИМАНИЕ: остались ресурсы: $left — проверьте Hetzner Console" >&2
    return 1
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
