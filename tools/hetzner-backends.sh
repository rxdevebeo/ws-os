#!/usr/bin/env bash
# Настоящие PostgreSQL, MariaDB, RabbitMQ и Kafka на соседнем сервере в
# Hetzner Networks: отказы (tools/backends/scenario.py) и скорость большой
# выборки и потока сообщений против Ubuntu на том же сервере.
#
#   tools/hetzner-backends.sh all       всё по порядку и down (down — и при ошибке)
#   tools/hetzner-backends.sh up        сеть 10.77.0.0/16, сервер с базами и сервер
#                                       программы — пока с Ubuntu
#   tools/hetzner-backends.sh linux     программа на Ubuntu и замер
#   tools/hetzner-backends.sh rebuild   вернуть Ubuntu на сервер программы
#   tools/hetzner-backends.sh deploy    записать WS-OS (переменные сборки ядра — из
#                                       окружения: WSOS_OUT_RX_GROW_KIB=0);
#                                       ONLY_APP=1 — для замера, без остальных программ
#   tools/hetzner-backends.sh bench ИМЯ замер WS-OS; итог — out/hetzner-backends/bench.jsonl
#   tools/hetzner-backends.sh scenario  отказы; STEPS, IDLE=86400 — сутки простоя
#   tools/hetzner-backends.sh down      удалить всё, что создал сценарий
#
#   DELAYS  добавленная задержка сети, мс ("0 20"); REPEAT — повторов (5);
#   MB      мегабайт в замере (100)
#   WHAT    что мерить ("pg bun mysql2 bun-mysql amqp kafka"); отправка —
#           "push-pg push-bun push-mysql2 push-bun-mysql push-amqp push-kafka"
#
# Ресурсы помечены wsos=backends. Платно: около 0,15 € в час; `down` обязателен.
# Остальные переменные — как у tools/hetzner-recovery.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
export PROFILE=${PROFILE:-release}
TYPES=${TYPES:-"ccx13 cpx32 cx33"} DB_TYPES=${DB_TYPES:-"cx43 cpx42 cpx41"}
stand=backends app_js=backends.js app_manifest=manifests/hetzner-backends.toml app_probe=/ disks=0
source tools/env.sh
source tools/hetzner-stand.sh
guest=10.77.1.10 base=10.77.1.20
kafka=kafka_2.13-4.3.2
kafka_sum=c2063485f90312bba795052df3e49b8eea337adf97f1111b946c60771c7a2f088055d2ccc7221d72fe30bd6a3f7a58348f14e14240eaddfe60446ea1c033618b
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
BUN_GLIBC=${BUN_GLIBC:-$cache/bun/bun-linux-x64/bun}

pick() { # pick wsos|db ПОЛЕ: поле сервера стенда
    hapi GET "/servers?label_selector=$label" | field "next(s for s in d['servers'] if (s['name'] == 'wsos-backends-db') == ('$1' == 'db'))$2"
}
address() { pick "${1:-wsos}" "['public_net']['ipv4']['ip']"; }
on() { # on АДРЕС КОМАНДА: сервер с Ubuntu
    ssh -F /dev/null -o ServerAliveInterval=15 -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$work/ssh/hosts" -o LogLevel=ERROR -o BatchMode=yes \
        -o IdentitiesOnly=yes -o ConnectTimeout=10 -o ControlMaster=auto -o ControlPath="$HOME/.ssh/wsos-be-%C" -o ControlPersist=60 -i "$SSH_KEY" "root@$1" "$2"
}
ready() { # Ubuntu отвечает и видит частную сеть
    local n
    # Частную карту, подключённую после загрузки, образ иногда не поднимает сам.
    local nic='dev=$(ip -o link | awk -F": " "/state DOWN/ {print \$2; exit}"); [ -z "$dev" ] ||
        { printf "[Match]\nName=$dev\n[Network]\nDHCP=ipv4\n" >/etc/systemd/network/60-private.network; networkctl reload; ip link set "$dev" up; }'
    for n in $(seq 60); do
        on "$1" "ip -4 addr | grep -q $2" 2>/dev/null && return 0
        ((n % 10)) || on "$1" "$nic" 2>/dev/null || true
        sleep 3
    done
    die "сервер $1 не готов"
}
create() { # create ИМЯ ТИПЫ АДРЕС
    local t out
    for t in $2; do
        if out=$(hapi POST /servers "{\"name\":\"$1\",\"server_type\":\"$t\",\"location\":\"$LOCATION\",\"image\":\"ubuntu-24.04\",\"ssh_keys\":[$key],\"labels\":{\"wsos\":\"$stand\"}}" 2>&1); then
            say "$1: $t, $LOCATION"
            attach_net "$(field "d['server']['id']" <<<"$out")" "$net" "$3"
            return
        fi
        echo "$t — $(sed -n 's/.*"message": *"\([^"]*\)".*/\1/p' <<<"$out" | head -1)" >&2
    done
    die "$1 не создан"
}
up_all() {
    python3 -I tools/hetzner-sweep.py delete --hours "${HETZNER_SWEEP_HOURS:-6}" || echo "ВНИМАНИЕ: уборка забытых стендов не удалась" >&2
    [[ -z $(left_of servers networks) ]] || die "стенд уже есть: сначала down"
    rm -f "$work/ssh/hosts"
    [[ -f $work/ssh/client ]] || {
        ssh-keygen -q -t ed25519 -N '' -f "$work/ssh/host_ed25519"
        ssh-keygen -q -t ed25519 -N '' -f "$work/ssh/client"
        cp "$work/ssh/client.pub" "$work/ssh/authorized_keys"
    }
    echo "* $(cut -d' ' -f1,2 "$work/ssh/host_ed25519.pub")" >"$work/ssh/known_hosts"
    key=$(hapi GET "/ssh_keys?fingerprint=$(ssh-keygen -E md5 -lf "$SSH_KEY" | cut -d' ' -f2 | sed 's/^MD5://')" | field "d['ssh_keys'][0]['id']")
    net=$(hapi POST /networks '{"name":"wsos-backends","ip_range":"10.77.0.0/16","labels":{"wsos":"backends"},"subnets":[{"type":"cloud","network_zone":"eu-central","ip_range":"10.77.1.0/24"}]}' | field "d['network']['id']")
    create wsos-backends-db "$DB_TYPES" "$base" &
    create wsos-backends "$TYPES" "$guest" &
    wait %1 && wait %2 || die "серверы"
    local db sut
    db=$(address db) sut=$(address)
    ready "$db" "$base" &
    ready "$sut" "$guest" &
    wait
    on "$db" "cat >/usr/local/bin/backends.sh && chmod 755 /usr/local/bin/backends.sh" <tools/backends/backends.sh
    on "$db" "set -e
        export DEBIAN_FRONTEND=noninteractive
        printf '#!/bin/sh\nexit 101\n' >/usr/sbin/policy-rc.d; chmod 755 /usr/sbin/policy-rc.d
        apt-get -qq update; apt-get -qq install -y postgresql-16 mariadb-server rabbitmq-server openjdk-21-jre-headless >/dev/null 2>&1
        cd /opt; curl -sSfO https://downloads.apache.org/kafka/${kafka#*-}/$kafka.tgz
        echo '$kafka_sum  $kafka.tgz' | sha512sum -c --quiet; tar xzf $kafka.tgz; rm $kafka.tgz
        useradd -m stand; mkdir -p /srv/stand; chown stand /srv/stand" || die "установка служб"
    services init && services start && services topic stand 3 && services topic flow 3 || die "службы"
    say "службы работают на $base"
}
services() { on "${db_ip:-$(address db)}" "su stand -c 'DATA=/srv/stand LISTEN=$base bash /usr/local/bin/backends.sh $*'"; }
pkgs() { # pkgs КАТАЛОГ: клиенты из tools/backends/bun.lock
    local root=$cache/dl-musl/root bun=$cache/bun-musl/bun-linux-x64-musl/bun
    mkdir -p "$cache/npm-backends"
    cp tools/backends/{package.json,bun.lock} "$cache/npm-backends/"
    BUN_INSTALL_CACHE_DIR=$cache/npm-cache "$root/lib/ld-musl-x86_64.so.1" --library-path "$root/usr/lib:$root/lib" \
        "$bun" install --cwd="$cache/npm-backends" --frozen-lockfile --ignore-scripts --os=linux --cpu=x64 --libc=musl >"$work/install.log" 2>&1 || die "пакеты"
}
linux() {
    pkgs
    ip=$(address)
    ready "$ip" "$guest"
    tar -C "$cache/npm-backends" -cf - node_modules -C "$PWD/userland/js" backends.js -C "$(dirname "$BUN_GLIBC")" bun |
        on "$ip" "mkdir -p /opt/be && tar -C /opt/be -xf - && systemctl reset-failed; systemctl stop be 2>/dev/null; systemd-run -q --unit=be --working-directory=/opt/be -E PORT=3000 -E BACKEND_HOST=$base /opt/be/bun backends.js"
    alive
    bench "${1:-linux}"
}
rebuild() {
    hapi POST "/servers/$(pick wsos "['id']")/actions/rebuild" '{"image":"ubuntu-24.04"}' >/dev/null || die "rebuild"
    ssh-keygen -q -R "$(address)" -f "$work/ssh/hosts" >/dev/null 2>&1 || true
    sleep 20
    ready "$(address)" "$guest"
}
deploy() {
    # Манифест замера — только на этот вызов: в `all` за ним идёт полный.
    local mac fw app_manifest=$app_manifest
    pkgs
    ip=$(address)
    mac=$(pick wsos "['private_net'][0]['mac_address']")
    mkdir -p "$work/secrets/net"
    # Замер — без соседних программ: на Ubuntu клиент тоже один.
    if [[ ${ONLY_APP:-0} == 1 ]]; then
        sed '/^# Волна/,$d' "$app_manifest" >"$work/bench.toml"
        app_manifest=$work/bench.toml
    fi
    printf '[network.private]\nmac = "%s"\nipv4_address = "%s/32"\n' "$mac" "$guest" >"$work/secrets/net/ipv4"
    tools/hetzner.sh rescue "$ip" | sed 's/^/    /'
    fw=$(firmware "$ip") || die "прошивка не определена"
    echo "$ip" | NODE_MODULES=$cache/npm-backends/node_modules RESCUE_TOFU=1 BUN=1 APP=$app_js MANIFEST=$app_manifest \
        tools/hetzner.sh deploy "$ip" server "$fw" >"$work/deploy.log" 2>&1 || die "запись: $(tail -5 "$work/deploy.log")"
    alive
}
delay() { # delay МС: к кругу до базы
    on "$db_ip" "dev=\$(ip -o -4 addr | awk '/$base/ { print \$2 }'); tc qdisc del dev \$dev root 2>/dev/null; [ $1 = 0 ] || tc qdisc add dev \$dev root netem delay $1ms limit 200000"
}
bench() { # bench ИМЯ: по строке JSON на замер
    local ms i what out
    ip=$(address) db_ip=$(address db)
    for what in amqp kafka; do [[ -n ${filled:-} ]] || app "/flow?kind=$what&fill=1&mb=1" >/dev/null || die "очередь $what"; done
    # После сбоя или перезапуска лидеры всех частей Kafka бывают у одного брокера:
    # поток идёт одним соединением вместо трёх, и замеры не сравнить.
    services balance || die "лидеры Kafka"
    for ms in ${DELAYS:-0 20}; do
        for ((i = 0; i < ${REPEAT:-5}; i++)); do
            for what in ${WHAT:-pg bun mysql2 bun-mysql amqp kafka}; do
                case $what in
                # Отправка: пачками в очередь или большими запросами в базу.
                push-amqp | push-kafka)
                    delay "$ms"
                    out=$(app "/flow?kind=${what#push-}&fill=1&mb=${MB:-100}" 180) || die "$what: $out" ;;
                push-*)
                    delay "$ms"
                    out=$(app "/push?driver=${what#push-}&mb=${MB:-100}" 180) || die "$what: $out" ;;
                amqp | kafka)
                    delay 0
                    [[ $what == kafka && -n ${kafka_full:-} ]] || app "/flow?kind=$what&fill=1&mb=${MB:-100}" 120 >/dev/null || die "очередь $what"
                    [[ $what != kafka ]] || kafka_full=1
                    delay "$ms"
                    out=$(app "/flow?kind=$what&mb=${MB:-100}" 180) || die "$what: $out" ;;
                *)
                    delay "$ms"
                    out=$(app "/pull?driver=$what&mb=${MB:-100}" 180) || die "$what: $out" ;;
                esac
                echo "{\"who\": \"$1\", \"delay\": $ms, \"what\": \"$what\", \"r\": $out}" >>"$work/bench.jsonl"
            done
        done
        table | grep -a "^$1 .* $ms "
    done
    delay 0
}
table() { # МБ/с: медиана, наименьшее и наибольшее
    python3 -I - "$work/bench.jsonl" <<'PY'
import collections, json, statistics, sys
t = collections.defaultdict(list)
for line in open(sys.argv[1]):
    d = json.loads(line)
    t[d["who"], d["what"], d["delay"]].append(d["r"]["bytes"] / d["r"]["ms"] / 1000)
for (who, what, ms), v in t.items():
    print(f"{who} {what} {ms} : {statistics.median(v):.1f} МБ/с ({min(v):.1f}–{max(v):.1f}, {len(v)})")
PY
}
scenario() {
    ip=$(address) db_ip=$(address db)
    local hole
    # Команды сценария — этот же файл: стенд и ключи уже известны.
    hole="env db_ip=$db_ip ip=$ip bash tools/hetzner-backends.sh"
    python3 -I tools/backends/scenario.py --app "http://$ip:3000" --wave "http://$ip:3010" --tight "http://$ip:3020" \
        --backends "$hole services" --cut "$hole link down" --mend "$hole link up" --hole "$hole drop on" --fill "$hole drop off" \
        --log "$hole log" --console "$hole console" --idle "${IDLE:-75}" ${STEPS:+--steps "$STEPS"}
}
down_all() {
    down
    for id in $(ids networks); do hapi DELETE "/networks/$id" >/dev/null && echo "удалена сеть $id"; done
    [[ -z $(left_of networks) ]] || { echo "ВНИМАНИЕ: осталась сеть" >&2; return 1; }
}

cmd=${1:-}
shift || true
case $cmd in
up) up_all ;;
down) down_all ;;
linux | rebuild | deploy | bench | scenario | services | table) "$cmd" "$@" ;;
log) ip=${ip:-$(address)}; console log 2000 ;;
console) ip=${ip:-$(address)}; console "$@" ;;
# Сервер с базами пропал из частной сети и вернулся.
link) on "$db_ip" "dev=\$(ip -o link | awk '/enp7s0|ens10/ { sub(\":\", \"\", \$2); print \$2; exit }'); ip link set \$dev $1; [ $1 = down ] || networkctl reconfigure \$dev" ;;
# Кадры теряются молча, в обе стороны.
drop)
    if [[ $1 == on ]]; then
        on "$db_ip" "nft 'add table inet cut; add chain inet cut i { type filter hook input priority 0; }; add chain inet cut o { type filter hook output priority 0; }; add rule inet cut i ip saddr $guest drop; add rule inet cut o ip daddr $guest drop'"
    else
        on "$db_ip" "nft delete table inet cut"
    fi
    ;;
all)
    trap down_all EXIT
    up_all
    linux linux
    ONLY_APP=1 deploy
    bench wsos
    deploy
    scenario
    ;;
*) sed -n '1d;/^#/!q;p' "$0"; exit 2 ;;
esac
