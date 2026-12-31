#!/usr/bin/env bash
# Стенд для прогона сервисов группами: сервер с базами, очередями и сборкой
# (tools/apps/stand.sh) и машина WS-OS с томом данных и слотами выпусков.
#
#   tools/hetzner-apps.sh up            сеть, оба сервера, два диска, службы и образ
#   tools/hetzner-apps.sh image         записать образ заново (после правки ядра)
#   tools/hetzner-apps.sh check         какие службы видит машина WS-OS: по частной
#                                       сети и по имени с TLS
#   tools/hetzner-apps.sh stand …       команда tools/apps/stand.sh на сервере
#                                       (start rabbit, app ИМЯ НОМЕР, cut 30, status)
#   tools/hetzner-apps.sh push          обновить на сервере compose.yml и stand.sh
#   tools/hetzner-apps.sh console …     команда консоли WS-OS
#   tools/hetzner-apps.sh deploy М …    выпуск с манифестом М ({PASSWORD} и {CA} —
#                                       из стенда), остальное — ключи wsos deploy;
#                                       без ключей — выпуск проверки связи
#   tools/hetzner-apps.sh reset         сброс питания машины WS-OS
#   tools/hetzner-apps.sh serve         сбрасывать питание по просьбе group.py
#   tools/hetzner-apps.sh size ТИП      сменить тип машины WS-OS, диск прежний
#                                       (cpx62 — тяжёлые группы, cpx42 — обычные)
#   tools/hetzner-apps.sh linux         машина сравнения: Ubuntu и nginx на сервере того
#                                       же типа, для group.py host и bench
#   tools/hetzner-apps.sh down          снять защиту и удалить всё
#
#   DB_TYPES, TYPES  типы серверов по порядку: "cpx52 cpx42 ccx23", "cpx42 ccx23";
#                    следующий — если прежнего нет или не пускает лимит ядер аккаунта
#
# Стенд живёт дольше шести часов: его ресурсы защищены от удаления, и
# tools/hetzner-sweep.py их оставляет. Платно, около 0,25 $ в час, и выключенный
# тоже: в конце — down. Остальные переменные — как у tools/hetzner-recovery.sh.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
export PROFILE=${PROFILE:-release}
TYPES=${TYPES:-"cpx42 ccx23"} DB_TYPES=${DB_TYPES:-"cpx52 cpx42 ccx23"}
stand=apps app_js=apps-stand.js app_probe=/ disks=0
source tools/env.sh
source tools/hetzner-stand.sh
app_manifest=$work/image.toml
guest=10.78.1.10 base=10.78.1.20

pick() { # pick wsos|db|linux ПОЛЕ
    local name=wsos-apps
    [[ $1 == wsos ]] || name+=-$1
    hapi GET "/servers?label_selector=$label" | field "next(s for s in d['servers'] if s['name'] == '$name')$2"
}
address() { pick "${1:-wsos}" "['public_net']['ipv4']['ip']"; }
on() { # on КОМАНДА: сервер со службами
    ssh -F /dev/null -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$work/ssh/hosts" -o LogLevel=ERROR -o BatchMode=yes \
        -o IdentitiesOnly=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 -o ControlMaster=auto -o ControlPath="$HOME/.ssh/wsos-apps-%C" -o ControlPersist=60 -i "$SSH_KEY" "root@${db:=$(address db)}" "$@"
}
message() { sed -n 's/.*"message": *"\([^"]*\)".*/\1/p' <<<"$1" | head -1; } # причина отказа API
action() { # action ПУТЬ JSON — запустить и дождаться
    local out id status
    out=$(hapi POST "$1" "$2" 2>&1) || die "$1: $(message "$out")"
    id=$(field "d['action']['id']" <<<"$out") || die "$1"
    for _ in $(seq 180); do
        status=$(hapi GET "/actions/$id" | field "d['action']['status']")
        [[ $status != success ]] || return 0
        [[ $status != error ]] || die "$1: ошибка действия"
        sleep 1
    done
    die "$1: действие не закончилось"
}
create() { # create ИМЯ ТИПЫ АДРЕС
    local t out id
    for t in $2; do
        if out=$(hapi POST /servers "{\"name\":\"$1\",\"server_type\":\"$t\",\"location\":\"$LOCATION\",\"image\":\"ubuntu-24.04\",\"ssh_keys\":[$key],\"labels\":{\"wsos\":\"apps\"}}" 2>&1); then
            id=$(field "d['server']['id']" <<<"$out")
            say "$1: $t, $LOCATION"
            attach_net "$id" "$net" "$3"
            return 0
        fi
        echo "$t — $(message "$out")" >&2
    done
    die "$1 не создан"
}
protect() { # protect true|false: все ресурсы стенда
    local id
    for id in $(ids servers); do action "/servers/$id/actions/change_protection" "{\"delete\":$1,\"rebuild\":$1}"; done
    for id in $(ids volumes); do action "/volumes/$id/actions/change_protection" "{\"delete\":$1}"; done
    for id in $(ids networks); do action "/networks/$id/actions/change_protection" "{\"delete\":$1}"; done
}
push() { tar -C tools/apps -cf - compose.yml stand.sh | on "mkdir -p /srv/stand && tar -C /srv/stand --no-same-owner -xf - && chmod 755 /srv/stand/stand.sh"; }
services() {
    for _ in $(seq 60); do
        on "ip -4 addr | grep -q $base" 2>/dev/null && break
        sleep 2
    done
    push
    on "/srv/stand/stand.sh init $base $db" >"$work/init.log" 2>&1 || die "установка служб: $(tail -5 "$work/init.log")"
    on "/srv/stand/stand.sh allow $(address) $guest && /srv/stand/stand.sh start && /srv/stand/stand.sh app probe 0" || die "службы"
}
up_all() {
    python3 -I tools/hetzner-sweep.py delete --hours "${HETZNER_SWEEP_HOURS:-6}" || echo "ВНИМАНИЕ: уборка забытых стендов не удалась" >&2
    [[ -z $(ids servers)$(ids volumes)$(ids networks) ]] || die "стенд уже есть: сначала down"
    rm -f "$work/ssh/hosts"
    mkdir -p "$work/secrets/release"
    [[ -f $work/ssh/client ]] || {
        ssh-keygen -q -t ed25519 -N '' -f "$work/ssh/host_ed25519"
        ssh-keygen -q -t ed25519 -N '' -f "$work/ssh/client"
        cp "$work/ssh/client.pub" "$work/ssh/authorized_keys"
    }
    echo "* $(cut -d' ' -f1,2 "$work/ssh/host_ed25519.pub")" >"$work/ssh/known_hosts"
    [[ -f $work/release ]] || ssh-keygen -q -t ed25519 -N '' -C release -f "$work/release"
    cp "$work/release.pub" "$work/secrets/release/ed25519.pub"
    key=$(key_id)
    net=$(hapi POST /networks '{"name":"wsos-apps","ip_range":"10.78.0.0/16","labels":{"wsos":"apps"},"subnets":[{"type":"cloud","network_zone":"eu-central","ip_range":"10.78.1.0/24"}]}' | field "d['network']['id']")
    create wsos-apps-db "$DB_TYPES" "$base" & local a=$!
    create wsos-apps "$TYPES" "$guest" & local b=$!
    wait $a && wait $b || die "серверы"
    local server
    server=$(pick wsos "['id']")
    # Первый пустой диск ядро берёт под том данных, второй — под выпуски.
    for t in 1 2; do
        for _ in $(seq 60); do
            hapi POST /volumes "{\"name\":\"wsos-apps-$t\",\"size\":20,\"server\":$server,\"automount\":false,\"labels\":{\"wsos\":\"apps\"}}" >/dev/null 2>&1 && break
            sleep 2
        done
    done
    [[ $(ids volumes | wc -w) == 2 ]] || die "диски не созданы"
    protect true
    services
    image
    check
}
alive() { # свой предел: общий ждёт до 20 минут
    local end=$((SECONDS + 240))
    until app "$app_probe" 3 >/dev/null 2>&1; do
        ((SECONDS < end)) || die "приложение не отвечает"
        sleep 1
    done
    say "приложение отвечает"
}
render() { # render МАНИФЕСТ КУДА: пароль и корневой сертификат стенда
    local pw ca text
    pw=$(on "sed -n s/^PASSWORD=//p /srv/stand/.env") ca=$(on "base64 -w0 /srv/stand/tls/ca.pem")
    # Ответ сервера — в манифест: ни кавычек, ни переводов строки.
    [[ $pw =~ ^[A-Za-z0-9_-]+$ && $ca =~ ^[A-Za-z0-9+/]+=*$ ]] || die "нет пароля или сертификата стенда"
    text=$(<"$1")
    text=${text//"{PASSWORD}"/"$pw"}
    (umask 077; printf '%s\n' "${text//"{CA}"/"$ca"}" >"$2")
}
deploy() {
    local m=${1:-manifests/apps-stand.toml}
    shift || true
    ip=$(address)
    render "$m" "$work/release.toml"
    (($#)) || set -- --live --untested
    WSOS_SSH_KEY=$work/ssh/client WSOS_KNOWN_HOSTS=$work/ssh/known_hosts WSOS_RELEASE_KEY=$work/release \
        tools/wsos deploy "wsos@$ip" --manifest "$work/release.toml" "$@"
}
image() {
    local fw mac
    ip=$(address)
    mac=$(pick wsos "['private_net'][0]['mac_address']")
    [[ -n $mac ]] || die "нет адаптера частной сети"
    mkdir -p "$work/secrets/net"
    # Адрес — статический: DNS стенда вместо того, что раздаёт DHCP.
    printf 'dhcp = false\nipv4_address = "%s/32"\nipv4_gateway = "172.31.1.1"\ndns = ["%s"]\n[network.private]\nmac = "%s"\nipv4_address = "%s/32"\n' \
        "$ip" "$(address db)" "$mac" "$guest" >"$work/secrets/net/ipv4"
    # Исправленное ядро приезжает с выпуском, без записи образа.
    printf 'allow\n' >"$work/secrets/release/kernel"
    render manifests/apps-stand.toml "$app_manifest"
    tools/hetzner.sh rescue "$ip" | sed 's/^/    /'
    fw=$(firmware "$ip") || die "прошивка не определена"
    say "сборка и запись образа ($fw), лог — $work/deploy.log"
    echo "$ip" | RESCUE_TOFU=1 BUN=1 APP=$app_js MANIFEST=$app_manifest tools/hetzner.sh deploy "$ip" server "$fw" >"$work/deploy.log" 2>&1 ||
        die "запись: $(tail -5 "$work/deploy.log")"
    alive
}
check() {
    local via only rc=0
    ip=$(address)
    only=$(on "docker compose -f /srv/stand/compose.yml --profile '*' ps --services --status running" | paste -sd,)
    for via in private public; do
        app "/check?via=$via&only=$only" 30 | python3 -I -c '
import json, sys
d = json.load(sys.stdin)
for name, r in sorted(d.items()):
    print("%-4s %-8s %-11s %s" % ("ok" if r["ok"] else "FAIL", sys.argv[1], name, r["v"]))
sys.exit(not d or not all(r["ok"] for r in d.values()))' "$via" || rc=1
    done
    return $rc
}
size() {
    local id rc=0
    [[ ${1:-} =~ ^[a-z]+[0-9]+$ ]] || die "тип сервера?"
    id=$(pick wsos "['id']")
    action "/servers/$id/actions/poweroff" '{}'
    # Не пустил лимит ядер — машина включается прежней.
    (action "/servers/$id/actions/change_type" "{\"server_type\":\"$1\",\"upgrade_disk\":false}") || rc=1
    action "/servers/$id/actions/poweron" '{}'
    ip=$(address)
    alive
    return $rc
}
key_id() { hapi GET "/ssh_keys?fingerprint=$(ssh-keygen -E md5 -lf "$SSH_KEY" | cut -d' ' -f2 | sed 's/^MD5://')" | field "d['ssh_keys'][0]['id']"; }
linux() { # файлы выпусков сервер служб раздаёт сам, по частной сети
    local pub db
    net=$(ids networks) key=$(key_id)
    [[ -n $net ]] || die "стенда нет"
    create wsos-apps-linux "$(pick wsos "['server_type']['name']")" 10.78.1.11
    action "/servers/$(pick linux "['id']")/actions/change_protection" '{"delete":true,"rebuild":true}'
    pub=$(on "[ -f /root/.ssh/linux ] || ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/linux; cat /root/.ssh/linux.pub")
    db=$(address linux)
    for _ in $(seq 60); do
        on "ip -4 addr | grep -q 10.78.1.11" 2>/dev/null && break
        sleep 2
    done
    # Снаружи открыт только SSH.
    on "echo '$pub' >>/root/.ssh/authorized_keys
        export DEBIAN_FRONTEND=noninteractive; apt-get -qq update && apt-get -qq install -y nginx bubblewrap rsync nftables >/dev/null
        rm -f /etc/nginx/sites-enabled/default
        printf 'table inet stand { chain input { type filter hook input priority 0; policy drop; ct state established,related accept; iifname lo accept; meta l4proto { icmp, ipv6-icmp } accept; udp sport 67 udp dport 68 accept; ip saddr 10.78.0.0/16 accept; tcp dport 22 accept; }; }\n' >/etc/nftables.conf
        mkdir -p /srv/apps /srv/stand
        systemctl enable --now nftables && nft list table inet stand >/dev/null" || die "файрвол машины сравнения не поднялся"
    db=$(address db)
    on "sync='rsync -aH -e \"ssh -i /root/.ssh/linux -o StrictHostKeyChecking=accept-new\"'
        eval \"\$sync /srv/repo root@10.78.1.11:/srv/\" && eval \"\$sync /srv/stand/.env /srv/stand/tls root@10.78.1.11:/srv/stand/\" && eval \"\$sync /srv/apps/base root@10.78.1.11:/srv/apps/\""
    say "машина сравнения готова: $(address linux)"
}
down_all() {
    local id
    protect false
    down
    for id in $(ids networks); do hapi DELETE "/networks/$id" >/dev/null && echo "удалена сеть $id"; done
    [[ -z $(ids servers)$(ids volumes)$(ids networks) ]] || { echo "ВНИМАНИЕ: стенд удалён не весь" >&2; return 1; }
}

serve() { # просьбы о сбросе питания от tools/apps/group.py: токен облака — только здесь
    local id
    id=$(pick wsos "['id']")
    while :; do
        if on "while [ ! -e /srv/apps/reset.ask ]; do sleep 1; done; rm -f /srv/apps/reset.ask"; then
            action "/servers/$id/actions/reset" '{}'
            on "touch /srv/apps/reset.done"
            say "сброс питания"
        else
            sleep 5
        fi
    done
}

# tools/apps/sync.sh берёт отсюда только функции.
[[ ${1:-} != --library ]] || return 0
cmd=${1:-}
shift || true
case $cmd in
up) up_all ;;
down) down_all ;;
image | check | push | size | services | deploy | serve | linux) "$cmd" "$@" ;;
stand) on "/srv/stand/stand.sh $(printf '%q ' "$@")" ;;
console) ip=$(address); console "$@" ;;
reset) action "/servers/$(pick wsos "['id']")/actions/reset" '{}'; ip=$(address); sleep 3; alive ;;
*) sed -n '2,/^set /s/^#//p' "$0"; exit 2 ;;
esac
