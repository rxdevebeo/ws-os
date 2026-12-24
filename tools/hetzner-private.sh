#!/usr/bin/env bash
# Частная сеть (kernel/src/net/links.rs) на Hetzner Networks: сервер WS-OS и
# сервер с «базой» (Ubuntu), которая слушает только частный адрес.
#
#   tools/hetzner-private.sh all    up, run и down (down — и при ошибке)
#   tools/hetzner-private.sh up     сеть 10.77.0.0/16, два сервера и образ
#   tools/hetzner-private.sh run    база по частной сети, 64 МиБ с неё, сервер
#                                   отключён от сети через API: ENETUNREACH,
#                                   сайт отвечает; то же после сброса
#   tools/hetzner-private.sh down   удалить всё, что создал сценарий
#
# Ресурсы помечены wsos=private; сценарий трогает только их. Платно: два
# сервера, около 0,02 € за прогон. `down` обязателен. Переменные — как у
# tools/hetzner-recovery.sh (HETZNER_API_TOKEN, SSH_KEY, LOCATION, TYPES).
set -euo pipefail
cd "$(dirname "$0")/.."
export PROFILE=${PROFILE:-release}
stand=private app_js=private-net.js app_manifest=manifests/hetzner-private.toml app_probe=/ disks=0
source tools/env.sh
source tools/hetzner-stand.sh
guest=10.77.1.10 base=10.77.1.20

pick() { # pick wsos|db ПОЛЕ: поле сервера стенда
    hapi GET "/servers?label_selector=$label" | field "next(s for s in d['servers'] if (s['name'] == 'wsos-private-db') == ('$1' == 'db'))$2"
}
address() { pick wsos "['public_net']['ipv4']['ip']"; }
attach() { # attach СЕРВЕР АДРЕС
    for _ in $(seq 60); do
        hapi POST "/servers/$1/actions/attach_to_network" "{\"network\":$(ids networks),\"ip\":\"$2\"}" >/dev/null 2>&1 && return 0
        sleep 2
    done
    die "сервер $1 не подключён к сети"
}
prepare_server() { # сеть, база и секрет с адресом частной сети
    local server=$1 key mac db_ip
    hapi POST /networks '{"name":"wsos-private","ip_range":"10.77.0.0/16","labels":{"wsos":"private"},"subnets":[{"type":"cloud","network_zone":"eu-central","ip_range":"10.77.1.0/24"}]}' >/dev/null || die "сеть"
    attach "$server" "$guest"
    key=$(hapi GET "/ssh_keys?fingerprint=$(ssh-keygen -E md5 -lf "$SSH_KEY" | cut -d' ' -f2 | sed 's/^MD5://')" | field "d['ssh_keys'][0]['id']")
    for t in $TYPES; do
        hapi POST /servers "{\"name\":\"wsos-private-db\",\"server_type\":\"$t\",\"location\":\"$LOCATION\",\"image\":\"ubuntu-24.04\",\"ssh_keys\":[$key],\"labels\":{\"wsos\":\"private\"}}" >/dev/null 2>&1 && break
    done
    attach "$(pick db "['id']")" "$base"
    for _ in $(seq 60); do
        mac=$(pick wsos "['private_net'][0]['mac_address']" 2>/dev/null) && [[ -n $mac ]] && break
        sleep 2
    done
    mkdir -p "$work/secrets/net"
    printf '[network.private]\nmac = "%s"\nipv4_address = "%s/32"\n' "$mac" "$guest" >"$work/secrets/net/ipv4"
    say "частная сеть: адаптер $mac, адрес $guest/32"
    db_ip=$(pick db "['public_net']['ipv4']['ip']")
    ssh-keygen -q -R "$db_ip" -f "$work/ssh/db_hosts" >/dev/null 2>&1 || true
    for _ in $(seq 60); do
        db "$db_ip" "ip -4 addr | grep -q $base" 2>/dev/null && break
        sleep 3
    done
    db "$db_ip" "cat >/root/db.py && systemd-run --unit=db --property=Restart=always python3 -I /root/db.py" <<'PY' || die "база не запущена"
import socket, threading
s = socket.create_server(("10.77.1.20", 25432))
def one(c):
    try:
        c.sendall(b"db\n")
        while d := c.recv(4096):
            if d.startswith(b"pull"):
                for _ in range(1024): c.sendall(bytes(65536))
                break
            c.sendall(b"pong\n")
    except OSError:
        pass
    c.close()
while True:
    c, _ = s.accept()
    threading.Thread(target=one, args=(c,), daemon=True).start()
PY
    say "база слушает $base:25432"
}
db() { # db АДРЕС КОМАНДА
    ssh -F /dev/null -o ServerAliveInterval=15 -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$work/ssh/db_hosts" -o LogLevel=ERROR \
        -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=10 -i "$SSH_KEY" "root@$1" "$2"
}

run() {
    local server r
    ip=$(address) || die "нет стенда: сначала up"
    server=$(pick wsos "['id']")
    console net | grep -a "^network" | sed 's/^/    /'
    r=$(app "/ask?host=$base")
    [[ $r == "ok db from $guest "* ]] || die "база по частной сети: $r"
    say "база по частной сети: $r мс"
    r=$(app "/pull?host=$base" 60)
    [[ ${r% *} == 67108867 ]] || die "64 МиБ с базы: $r"
    say "64 МиБ с базы за ${r#* } мс"
    [[ $(app "/hold?host=$base") == ok ]] || die "долгое соединение"
    hapi POST "/servers/$server/actions/detach_from_network" "{\"network\":$(ids networks)}" >/dev/null || die "отключение от сети"
    for _ in $(seq 60); do
        app / 5 >/dev/null || die "сайт не отвечает без частной сети"
        [[ $(metric net_links_down) != 1 ]] || break
        sleep 1
    done
    console net | grep -a "^network" | sed 's/^/    /'
    unreachable "отключён от сети"
    sleep 6
    [[ $(app /held) != open ]] || die "соединение с базой не закрыто"
    hapi POST "/servers/$server/actions/reset" '{}' >/dev/null
    sleep 5
    alive
    console net | grep -a "^network" | sed 's/^/    /'
    unreachable "после сброса"
    echo "ok   hetzner-private"
}
unreachable() {
    local r ms
    r=$(app "/code?host=$base")
    ms=$(number "${r#* }") || die "$1: ответ программы"
    [[ $r == "ENETUNREACH "* && $ms -lt 2000 ]] || die "$1: соединение с базой: $r"
    app / 5 >/dev/null || die "$1: сайт не отвечает"
    say "$1: соединение с базой — $r мс, сайт отвечает"
}
# Серверы и сеть: сеть удаляется после серверов.
down_all() {
    down
    for id in $(ids networks); do hapi DELETE "/networks/$id" >/dev/null && echo "удалена сеть $id"; done
    [[ -z $(ids networks) ]] || { echo "ВНИМАНИЕ: осталась сеть" >&2; return 1; }
}

case ${1:-} in
up | run) "$1" ;;
down) down_all ;;
all)
    trap down_all EXIT
    up
    run
    ;;
*) sed -n '2,17p' "$0"; exit 2 ;;
esac
