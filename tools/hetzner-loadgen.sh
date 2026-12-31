#!/usr/bin/env bash
# Временные генераторы нагрузки в Hetzner Cloud: клиенты с разных адресов
# рядом с сервером WS-OS (тот же ЦОД). Платные ресурсы — удалять после замера.
#
#   tools/hetzner-loadgen.sh up N        создать N серверов (CX23, Ubuntu 24.04,
#                                        в ЦОД сервера WS-OS) с ключом SSH_KEY,
#                                        скопировать tools/load.py
#   tools/hetzner-loadgen.sh hosts       адреса генераторов
#   tools/hetzner-loadgen.sh run 'КОМАНДА {i}' ...
#                                        на всех генераторах одновременно; {i} —
#                                        номер генератора (0..N-1), {host} — его
#                                        адрес; вывод — с префиксом [i]
#   tools/hetzner-loadgen.sh down        удалить все генераторы (метка wsos=loadgen)
#
# Адрес сервера WS-OS для up — WSOS_HOST. Токен API — HETZNER_API_TOKEN в окружении или в .env. Цена CX23 в hel1 —
# около 0,01 € в час за сервер; `down` обязателен, иначе — 6,5 € в месяц каждый.
set -euo pipefail
cd "$(dirname "$0")/.."
# .env не исполняется: из него берётся только значение HETZNER_API_TOKEN.
[[ -n ${HETZNER_API_TOKEN:-} || ! -f .env ]] || HETZNER_API_TOKEN=$(sed -n 's/^[[:space:]]*\(export[[:space:]]\+\)\?HETZNER_API_TOKEN=["'\'']\?\([A-Za-z0-9]*\)["'\'']\?[[:space:]]*$/\2/p' .env | tail -n 1)
[[ -n ${HETZNER_API_TOKEN:-} ]] || { echo "нет HETZNER_API_TOKEN" >&2; exit 1; }
SSH_KEY=${SSH_KEY:-$HOME/.ssh/hetzner}
WSOS_HOST=${WSOS_HOST:-}
TYPE=${TYPE:-cx23}
# Ключ хоста одноразового сервера принимается один раз за запуск: подмена
# посреди сценария — отказ.
known_hosts=$(mktemp)
ssh_opts=(-i "$SSH_KEY" -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$known_hosts" -o LogLevel=ERROR -o ConnectTimeout=10)

hapi() {
    curl --silent --show-error --fail-with-body -X "$1" -H @<(printf 'Authorization: Bearer %s\n' "$HETZNER_API_TOKEN") \
        -H "Content-Type: application/json" ${3:+--data "$3"} "https://api.hetzner.cloud/v1$2"
}

hosts() {
    hapi GET "/servers?label_selector=wsos%3Dloadgen&per_page=50" |
        python3 -c "import json,sys; [print(s['public_net']['ipv4']['ip']) for s in sorted(json.load(sys.stdin)['servers'], key=lambda s: s['name'])]"
}

case ${1:-} in
up)
    # Стенды, забытые прежними прогонами: платные.
    HETZNER_API_TOKEN=$HETZNER_API_TOKEN python3 -I tools/hetzner-sweep.py delete --hours "${HETZNER_SWEEP_HOURS:-6}" ||
        echo "ВНИМАНИЕ: уборка забытых стендов не удалась" >&2
    n=${2:?число генераторов}
    [[ -n $WSOS_HOST ]] || { echo "нужен WSOS_HOST: адрес сервера WS-OS" >&2; exit 2; }
    location=$(hapi GET /servers | python3 -c "import json,sys; print(next(s['location']['name'] for s in json.load(sys.stdin)['servers'] if s['public_net']['ipv4']['ip'] == sys.argv[1]))" "$WSOS_HOST")
    fp=$(ssh-keygen -E md5 -lf "$SSH_KEY" | cut -d' ' -f2 | sed 's/^MD5://')
    key=$(hapi GET /ssh_keys | python3 -c "import json,sys; print(next(k['id'] for k in json.load(sys.stdin)['ssh_keys'] if k['fingerprint'] == sys.argv[1]))" "$fp")
    for ((i = 0; i < n; i++)); do
        hapi POST /servers "{\"name\":\"wsos-loadgen-$i\",\"server_type\":\"$TYPE\",\"location\":\"$location\",\"image\":\"ubuntu-24.04\",\"ssh_keys\":[$key],\"labels\":{\"wsos\":\"loadgen\"}}" >/dev/null
        echo "создан wsos-loadgen-$i ($TYPE, $location)"
    done
    for host in $(hosts); do
        for _ in $(seq 60); do
            ssh "${ssh_opts[@]}" "root@$host" true 2>/dev/null && break
            sleep 5
        done
        scp "${ssh_opts[@]}" -q tools/load.py "root@$host:/root/load.py"
        # Много одновременных соединений с одного генератора.
        ssh "${ssh_opts[@]}" "root@$host" "ulimit -n 65536; sysctl -qw net.ipv4.ip_local_port_range='10000 65000'" || true
        echo "готов $host"
    done
    ;;
hosts)
    hosts
    ;;
run)
    shift
    mapfile -t list < <(hosts)
    pids=()
    for i in "${!list[@]}"; do
        host=${list[$i]}
        cmd=${1//\{i\}/$i}
        cmd=${cmd//\{host\}/$host}
        (( $# > 1 && i > 0 )) && { cmd=${2//\{i\}/$i}; cmd=${cmd//\{host\}/$host}; }
        ssh "${ssh_opts[@]}" "root@$host" "ulimit -n 65536; cd /root; $cmd" 2>&1 | sed "s/^/[$i] /" &
        pids+=($!)
    done
    wait "${pids[@]}"
    ;;
down)
    ids=$(hapi GET "/servers?label_selector=wsos%3Dloadgen&per_page=50" | python3 -c "import json,sys; [print(s['id'], s['name']) for s in json.load(sys.stdin)['servers']]")
    while read -r id name; do
        [[ -n $id ]] || continue
        hapi DELETE "/servers/$id" >/dev/null && echo "удалён $name ($id)"
    done <<<"$ids"
    left=$(hosts | wc -l)
    echo "генераторов осталось: $left"
    ;;
*)
    sed -n '1d;/^#/!q;p' "$0"; exit 2 ;;
esac
