#!/usr/bin/env bash
# Базы и очереди стенда tools/hetzner-apps.sh; выполняется на его сервере с
# Ubuntu от root, рядом — compose.yml.
#
#   stand.sh init PRIVATE PUBLIC  Docker, DNS, сертификаты, пароль, закрытые порты
#   stand.sh allow АДРЕС [ЧАСТНЫЙ]  публичный адрес машины WS-OS: ему открыты порты,
#                                 на ЧАСТНЫЙ (10.78.1.10) ведут имена *.apps.test
#   stand.sh start [ИМЯ…]         запустить и дождаться; без имён — pg mariadb
#                                 valkey mailpit, ещё есть rabbit mysql mongo
#                                 opensearch elastic
#   stand.sh stop|restart|kill ИМЯ…
#   stand.sh drop ИМЯ НОМЕР   удалить данные сервиса
#   stand.sh app ИМЯ НОМЕР        база и пользователь ИМЯ во всех запущенных базах,
#                                 vhost RabbitMQ; НОМЕР — база Valkey (0–63)
#   stand.sh cut СЕКУНД           службы отрезаны от машины WS-OS: кадры молча теряются
#   stand.sh name ИМЯ АДРЕС       адрес имени в DNS стенда (вариант T: смена адреса)
#   stand.sh status
#
# Порты: pg 5432, mariadb 3306, mysql 3307, valkey 6379 (TLS 6380), rabbit 5672
# (TLS 5671), mongo 27017, opensearch 9200, elastic 9201, SMTP 1025, письма 8025.
# TLS у баз — на том же порту, имя db.apps.test, корень — tls/ca.pem.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
usual="pg mariadb valkey mailpit"
env_of() { sed -n "s/^$1=//p" .env; }
# Все службы названы явно, поэтому профили не мешают.
dc() { docker compose --profile '*' "$@"; }
name_ok() { [[ $1 =~ ^[a-z][a-z0-9_]{0,30}$ ]] || { echo "имя: строчные буквы, цифры, _" >&2; exit 2; }; }

rules() { # открыто только машине WS-OS и частной сети; остальным — SSH
    local sut
    sut=$(cat sut 2>/dev/null || true)
    nft -f - <<EOF
table inet stand
delete table inet stand
table inet stand {
    chain input {
        type filter hook input priority 0; policy drop;
        ct state established,related accept
        iifname { "lo", "docker0" } accept
        iifname "br-*" accept
        meta l4proto { icmp, ipv6-icmp } accept
        udp sport 67 udp dport 68 accept
        ip saddr 10.78.0.0/16 accept
        ${sut:+ip saddr $sut accept}
        tcp dport 22 accept
    }
}
EOF
}
alive() { # alive ИМЯ: служба отвечает на запрос, а не только слушает порт
    local pw
    pw=$(env_of PASSWORD)
    case $1 in
    pg) dc exec -T pg psql -h 127.0.0.1 -U stand -c 'select 1' ;;
    mariadb) dc exec -T -e MYSQL_PWD="$pw" mariadb mariadb -h 127.0.0.1 -u root -e 'select 1' ;;
    mysql) dc exec -T -e MYSQL_PWD="$pw" mysql mysql -h 127.0.0.1 -P 3307 -u root -e 'select 1' ;;
    valkey) dc exec -T -e REDISCLI_AUTH="$pw" valkey valkey-cli ping | grep PONG ;;
    rabbit) dc exec -T rabbit rabbitmqctl await_startup --timeout 5 ;;
    mongo) mongo 'if (!db.hello().isWritablePrimary) quit(1)' ;;
    opensearch) curl -sf 'http://127.0.0.1:9200/_cluster/health?wait_for_status=yellow&timeout=1s' ;;
    elastic) curl -sf 'http://127.0.0.1:9201/_cluster/health?wait_for_status=yellow&timeout=1s' ;;
    mailpit) curl -sf http://127.0.0.1:8025/readyz ;;
    *) echo "нет такой службы: $1" >&2; exit 2 ;;
    esac
}
mongo() { dc exec -T mongo mongosh --quiet -u stand -p "$(env_of PASSWORD)" admin --eval "$1"; }
wait_one() {
    local end=$((SECONDS + 180))
    until alive "$1" >/dev/null 2>&1; do
        # Набор реплик из одного узла создаётся один раз; ждёт выбора.
        [[ $1 != mongo ]] || mongo "try { rs.status() } catch (e) { rs.initiate({_id: 'rs0', members: [{_id: 0, host: '$(env_of PRIVATE):27017'}]}) }" >/dev/null 2>&1 || true
        ((SECONDS < end)) || { echo "$1 не отвечает: $(dc logs --tail 5 "$1" 2>&1)" >&2; return 1; }
        sleep 1
    done
    echo "$1 отвечает"
}
wait_all() {
    local s rc=0 jobs=()
    for s; do wait_one "$s" & jobs+=($!); done
    for s in "${jobs[@]}"; do wait "$s" || rc=1; done
    return $rc
}
running() { dc ps --services --status running | grep -qx "$1"; }

cmd=${1:-}
shift || true
case $cmd in
init)
    private=${1:?частный адрес} public=${2:?публичный адрес}
    export DEBIAN_FRONTEND=noninteractive
    apt-get -qq update
    apt-get -qq install -y docker.io docker-compose-v2 docker-buildx dnsmasq nftables openssl jq >/dev/null
    sysctl -qw vm.max_map_count=262144 vm.overcommit_memory=1
    printf 'vm.max_map_count=262144\nvm.overcommit_memory=1\n' >/etc/sysctl.d/90-stand.conf
    umask 077
    [[ -f .env ]] || printf 'PASSWORD=%s\nPRIVATE=%s\nPUBLIC=%s\n' "$(openssl rand -hex 16)" "$private" "$public" >.env
    if [[ ! -f tls/cert.pem ]]; then
        mkdir -p tls
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 90 -subj "/CN=wsos apps stand" \
            -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout ca.key -out tls/ca.pem 2>/dev/null
        openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=db.apps.test -keyout tls/key.pem -out csr 2>/dev/null
        openssl x509 -req -in csr -CA tls/ca.pem -CAkey ca.key -CAcreateserial -days 90 -out tls/cert.pem \
            -extfile <(echo "subjectAltName=DNS:db.apps.test,DNS:*.apps.test,IP:$private,IP:$public") 2>/dev/null
        openssl rand -base64 512 >tls/mongo.key
        rm csr
        # Пользователь служб в этих образах — 999.
        chown -R 999:999 tls
        chmod 700 tls; chmod 600 tls/key.pem; chmod 400 tls/mongo.key
    fi
    printf 'listeners.tcp.default = 5672\nlisteners.ssl.default = 5671\nssl_options.cacertfile = /tls/ca.pem\nssl_options.certfile = /tls/cert.pem\nssl_options.keyfile = /tls/key.pem\nssl_options.verify = verify_none\n' >rabbit.conf
    chmod 644 rabbit.conf
    mkdir -p names
    # По публичному адресу: DNS машины WS-OS — в основной сети.
    printf 'bind-interfaces\nlisten-address=%s\nno-resolv\nserver=185.12.64.1\nserver=185.12.64.2\nlocal-ttl=5\nhostsdir=%s/names\nlocal=/apps.test/\nconf-file=%s/sut.conf\n' "$public" "$PWD" "$PWD" >/etc/dnsmasq.d/stand.conf
    touch sut.conf
    echo "$public db.apps.test" >names/db.apps.test
    # Каталог стенда закрыт, а dnsmasq работает от своего пользователя.
    chmod 711 .; chmod 755 names; chmod 644 sut.conf names/*
    systemctl restart dnsmasq
    rules
    printf '[Unit]\nAfter=network-online.target docker.service\n[Service]\nType=oneshot\nExecStart=%s/stand.sh rules\n[Install]\nWantedBy=multi-user.target\n' "$PWD" >/etc/systemd/system/stand-rules.service
    systemctl enable -q stand-rules
    ;;
allow)
    [[ ${1:-} =~ ^[0-9.]+$ && ${2:-10.78.1.10} =~ ^[0-9.]+$ ]] || { echo "нужен адрес IPv4" >&2; exit 2; }
    echo "$1" >sut
    echo "address=/apps.test/${2:-10.78.1.10}" >sut.conf
    systemctl restart dnsmasq
    rules
    ;;
rules) rules ;;
start)
    for s in ${*:-$usual}; do [[ " $usual rabbit mysql mongo opensearch elastic " == *" $s "* ]] || { echo "нет такой службы: $s" >&2; exit 2; }; done
    dc up -d --quiet-pull ${*:-$usual}
    wait_all ${*:-$usual}
    ;;
stop | kill) dc "$cmd" "${@:?имя службы}" ;;
restart) dc restart "${@:?имя службы}"; wait_all "$@" ;;
app)
    name_ok "${1:-}"
    [[ ${2:-} =~ ^[0-9]+$ ]] && (($2 < 64)) || { echo "номер базы Valkey: 0–63" >&2; exit 2; }
    pw=$(env_of PASSWORD) made=
    if running pg; then
        dc exec -T pg psql -q -v ON_ERROR_STOP=1 -U stand postgres <<EOF
SELECT 'CREATE ROLE $1 LOGIN PASSWORD ''$pw''' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '$1') \gexec
SELECT 'CREATE DATABASE $1 OWNER $1' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = '$1') \gexec
\c $1
CREATE EXTENSION IF NOT EXISTS vector;
EOF
        made+=" pg"
    fi
    for s in mariadb mysql; do
        running $s || continue
        port=3306; [[ $s == mariadb ]] || port=3307
        dc exec -T -e MYSQL_PWD="$pw" $s $s -h 127.0.0.1 -P $port -u root <<EOF
CREATE DATABASE IF NOT EXISTS \`$1\` CHARACTER SET utf8mb4;
CREATE USER IF NOT EXISTS '$1'@'%' IDENTIFIED BY '$pw';
GRANT ALL ON \`$1\`.* TO '$1'@'%';
EOF
        made+=" $s"
    done
    if running rabbit; then
        dc exec -T rabbit rabbitmqctl -q list_vhosts | grep -qx "$1" || dc exec -T rabbit rabbitmqctl -q add_vhost "$1"
        dc exec -T rabbit rabbitmqctl -q set_permissions -p "$1" stand '.*' '.*' '.*'
        made+=" rabbit"
    fi
    ! running valkey || made+=" valkey/$2"
    echo "$1:$made"
    ;;
drop) # drop ИМЯ НОМЕР: данные сервиса во всех базах, дальше — app
    name_ok "${1:-}"
    [[ ${2:-} =~ ^[0-9]+$ ]] && (($2 < 64)) || { echo "номер базы Valkey: 0–63" >&2; exit 2; }
    pw=$(env_of PASSWORD)
    ! running pg || dc exec -T pg psql -q -U stand postgres -c "DROP DATABASE IF EXISTS \"$1\" WITH (FORCE)"
    for s in mariadb mysql; do
        port=3306; [[ $s == mariadb ]] || port=3307
        ! running $s || dc exec -T -e MYSQL_PWD="$pw" $s $s -h 127.0.0.1 -P $port -u root -e "DROP DATABASE IF EXISTS \`$1\`"
    done
    ! running rabbit || dc exec -T rabbit rabbitmqctl -q delete_vhost "$1" >/dev/null 2>&1 || true
    ! running valkey || dc exec -T -e REDISCLI_AUTH="$pw" valkey valkey-cli -n "$2" FLUSHDB >/dev/null
    ;;
cut)
    [[ ${1:-} =~ ^[0-9]+$ ]] || { echo "сколько секунд?" >&2; exit 2; }
    sut=$(cat sut) ports="3306, 3307, 5432, 5671, 5672, 6379, 6380, 9200, 9201, 27017"
    # Только порты служб: клиент проверок на этом же сервере остаётся на связи.
    nft "table inet cut { chain i { type filter hook input priority -10; ip saddr { 10.78.1.10, $sut } tcp dport { $ports } drop; }; chain o { type filter hook output priority -10; ip daddr { 10.78.1.10, $sut } tcp sport { $ports } drop; }; }"
    trap 'nft delete table inet cut' EXIT
    sleep "$1"
    ;;
name)
    [[ ${1:-} =~ ^[a-z0-9.-]+\.apps\.test$ && ${2:-} =~ ^[0-9.]+$ ]] || { echo "ИМЯ.apps.test и адрес IPv4" >&2; exit 2; }
    echo "$2 $1" >"names/$1"
    chmod 644 "names/$1"
    systemctl reload dnsmasq
    ;;
status) dc ps -a --format 'table {{.Service}}\t{{.Status}}'; docker stats --no-stream --format '{{.Name}} {{.MemUsage}}'; free -m; df -h / ;;
*) sed -n '1d;/^#/!q;p' "$0"; exit 2 ;;
esac
