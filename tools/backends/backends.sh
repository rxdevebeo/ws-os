#!/usr/bin/env bash
# Настоящие база и очередь для сценариев частной сети (tools/test-backends.sh,
# tools/hetzner-backends.sh): PostgreSQL, MariaDB, RabbitMQ и три брокера Kafka
# от обычного пользователя, данные — в $DATA.
#
#   backends.sh init            каталоги данных, таблицы, пользователи
#   backends.sh start  [ИМЯ…]   pg mariadb rabbit kafka1 kafka2 kafka3 (все)
#   backends.sh stop   [ИМЯ…]   остановка по правилам (SIGTERM, SIGINT у pg)
#   backends.sh kill   [ИМЯ…]   SIGKILL — как сбой
#   backends.sh topic ИМЯ [ЧАСТЕЙ]  тема с тремя копиями, min.insync.replicas=2
#   backends.sh leader ТЕМА     номер брокера — лидера части 0
#   backends.sh balance         лидеры частей — снова на разных брокерах
#
#   DATA    каталог данных
#   LISTEN  адрес, который слушают (127.0.0.1)
#   PUBLIC  адрес, который видит программа (advertised.listeners Kafka)
#   ROOT    каталог с распакованными пакетами Ubuntu вместо установленных:
#           накладывается на / в своём пространстве имён, без прав root
#
# Порты: 15432 pg, 13306 mariadb, 15673 rabbit, 19092–19094 kafka. Пароль —
# «stand» у всех: это стенд, а не образец настройки.
set -euo pipefail
self=$(readlink -f "$0")
DATA=${DATA:?каталог данных}
LISTEN=${LISTEN:-127.0.0.1} PUBLIC=${PUBLIC:-$LISTEN}
export DATA LISTEN PUBLIC
if [[ -n ${ROOT:-} && -z ${STAND_INSIDE:-} ]]; then
    export STAND_INSIDE=1 ROOT
    exec unshare --user --map-root-user --mount bash -c '
        # /usr целиком не наложить: под ним бывают чужие точки монтирования.
        over() { mount -t overlay overlay -o "lowerdir=$ROOT$1:$1" "$2"; }
        for d in /usr/bin /usr/sbin /usr/share /etc; do over $d $d || exit 1; done
        m=$DATA/.lib && mkdir -p "$m" && mount -t tmpfs tmpfs "$m" || exit 1
        for e in /usr/lib/* "$ROOT"/usr/lib/*; do
            n=${e##*/}
            [[ ! -e $m/$n && ! -L $m/$n ]] || continue
            if [[ -L $e || ! -d $e ]]; then cp -P "$e" "$m/$n"
            elif mkdir "$m/$n"; [[ -d $ROOT/usr/lib/$n && -d /usr/lib/$n ]]; then over "/usr/lib/$n" "$m/$n"
            else mount --rbind "$e" "$m/$n"
            fi || exit 1
        done
        mount --rbind "$m" /usr/lib && export PATH=/usr/sbin:/usr/bin
        exec unshare --user --map-user='"$(id -u)"' --map-group='"$(id -g)"' bash "$@"' _ "$self" "$@"
fi
pgbin=/usr/lib/postgresql/16/bin
kafka=$(echo "${ROOT:-}"/opt/kafka_*)
java=$(echo /usr/lib/jvm/java-21-openjdk-*/bin/java)
export JAVA_HOME=${java%/bin/java} KAFKA_HEAP_OPTS=${KAFKA_HEAP_OPTS:--Xms256m -Xmx512m}
all="pg mariadb rabbit kafka1 kafka2 kafka3"
cd "$DATA" 2>/dev/null || { mkdir -p "$DATA" && cd "$DATA"; }

rabbit_env() {
    export HOME=$DATA/rabbit RABBITMQ_NODENAME=stand@localhost RABBITMQ_NODE_IP_ADDRESS=$LISTEN RABBITMQ_NODE_PORT=15673 \
        RABBITMQ_MNESIA_BASE=$DATA/rabbit/db RABBITMQ_LOG_BASE=$DATA/rabbit/log RABBITMQ_CONFIG_FILE=$DATA/rabbit/rabbitmq \
        RABBITMQ_ENABLED_PLUGINS_FILE=$DATA/rabbit/plugins RABBITMQ_DIST_PORT=15674 ERL_EPMD_PORT=14369 ERL_EPMD_ADDRESS=127.0.0.1
}
up() { # up ПОРТ: порт слушают
    for _ in $(seq 600); do
        (exec 3<>"/dev/tcp/$LISTEN/$1") 2>/dev/null && return 0
        sleep 0.1
    done
    echo "порт $1 не слушают" >&2
    return 1
}
port() { case $1 in pg) echo 15432 ;; mariadb) echo 13306 ;; rabbit) echo 15673 ;; kafka?) echo $((19091 + ${1#kafka})) ;; esac; }
run() { # run ИМЯ КОМАНДА…: в фоне, номер процесса — в ИМЯ.pid
    local name=$1
    shift
    setsid "$@" >>"$DATA/$name.log" 2>&1 </dev/null &
    echo $! >"$DATA/$name.pid"
}
start_one() {
    case $1 in
    pg) run pg "$pgbin/postgres" -D "$DATA/pg" ;;
    # Сама MariaDB закрывает соединение после 8 ч простоя; сценарий ждёт сутки.
    mariadb) run mariadb /usr/sbin/mariadbd --no-defaults --datadir="$DATA/mariadb" --bind-address="$LISTEN" --port=13306 \
        --socket="$DATA/mariadb.sock" --pid-file="$DATA/mariadbd.pid" --max-allowed-packet=64M --innodb-buffer-pool-size=256M --max-connections=200 --wait-timeout=172800 ;;
    rabbit) (rabbit_env; run rabbit /usr/lib/rabbitmq/lib/rabbitmq_server-*/sbin/rabbitmq-server) ;;
    kafka?) run "$1" "$java" ${KAFKA_HEAP_OPTS} -cp "$kafka/libs/*" "-Dlog4j2.configurationFile=$kafka/config/log4j2.yaml" \
        "-Dkafka.logs.dir=$DATA/$1-logs" kafka.Kafka "$DATA/$1.properties" ;;
    *) echo "нет такой службы: $1" >&2; return 2 ;;
    esac
}
# Процессы службы: оболочка rabbitmq-server живёт отдельно от beam.smp.
pids() {
    local p
    [[ -f $1.pid ]] || return 0
    p=$(<"$1.pid")
    pgrep -s "$p" || true
}
signal() { # signal СИГНАЛ ИМЯ
    local p sig=$1
    [[ $2 != pg || $sig != TERM ]] || sig=INT
    p=$(pids "$2")
    [[ -z $p ]] || kill -"$sig" $p 2>/dev/null || true
    for _ in $(seq 600); do
        [[ -n $(pids "$2") ]] || return 0
        sleep 0.1
    done
    echo "$2 не остановился" >&2
    return 1
}

cmd=${1:?команда}
shift
case $cmd in
init)
    mkdir -p rabbit/db rabbit/log mariadb
    printf stand >pw
    "$pgbin/initdb" -D pg -U stand --pwfile=pw -A scram-sha-256 -E UTF8 --locale=C --no-sync >init.log
    cat >>pg/postgresql.conf <<EOF
listen_addresses = '$LISTEN'
port = 15432
unix_socket_directories = '$DATA'
max_connections = 200
shared_buffers = 256MB
EOF
    echo "host all all 0.0.0.0/0 scram-sha-256" >>pg/pg_hba.conf
    mariadb-install-db --no-defaults --datadir="$DATA/mariadb" --auth-root-authentication-method=normal --skip-test-db >>init.log 2>&1
    printf 'loopback_users = none\ndefault_user = stand\ndefault_pass = stand\n' >rabbit/rabbitmq.conf
    echo "[]." >rabbit/plugins
    id=$("$java" -cp "$kafka/libs/*" kafka.tools.StorageTool random-uuid)
    for n in 1 2 3; do
        cat >kafka$n.properties <<EOF
process.roles=broker,controller
node.id=$n
controller.quorum.voters=1@127.0.0.1:18091,2@127.0.0.1:18092,3@127.0.0.1:18093
listeners=CLIENT://$LISTEN:$((19091 + n)),INNER://127.0.0.1:$((18071 + n)),CONTROLLER://127.0.0.1:$((18090 + n))
advertised.listeners=CLIENT://$PUBLIC:$((19091 + n)),INNER://127.0.0.1:$((18071 + n))
listener.security.protocol.map=CLIENT:PLAINTEXT,INNER:PLAINTEXT,CONTROLLER:PLAINTEXT
inter.broker.listener.name=INNER
controller.listener.names=CONTROLLER
log.dirs=$DATA/kafka$n
default.replication.factor=3
min.insync.replicas=2
offsets.topic.replication.factor=3
offsets.topic.num.partitions=3
transaction.state.log.replication.factor=3
group.initial.rebalance.delay.ms=0
auto.create.topics.enable=false
log.segment.bytes=104857600
EOF
        "$java" -cp "$kafka/libs/*" kafka.tools.StorageTool format -t "$id" -c kafka$n.properties >>init.log 2>&1 &
    done
    wait
    start_one mariadb && up 13306
    mariadb --no-defaults -S mariadb.sock -u root -e "CREATE DATABASE stand; CREATE USER stand IDENTIFIED BY 'stand'; GRANT ALL ON stand.* TO stand;
        CREATE TABLE stand.writes (id VARCHAR(64) PRIMARY KEY); CREATE TABLE stand.big (id INT PRIMARY KEY, body VARCHAR(1024) CHARACTER SET latin1 NOT NULL);
        INSERT INTO stand.big SELECT seq, REPEAT(CHAR(97 + seq % 26), 1000) FROM stand.seq_1_to_100000"
    start_one pg && up 15432
    # Порт открыт раньше, чем база принимает подключения.
    for _ in $(seq 300); do "$pgbin/pg_isready" -qh "$DATA" -p 15432 && break; sleep 0.1; done
    PGPASSWORD=stand psql -qh "$DATA" -p 15432 -U stand postgres -c "CREATE DATABASE stand"
    PGPASSWORD=stand psql -qh "$DATA" -p 15432 -U stand stand -c "CREATE TABLE writes (id text PRIMARY KEY)" \
        -c "CREATE TABLE big (id int PRIMARY KEY, body text NOT NULL)" -c "ALTER TABLE big ALTER body SET STORAGE PLAIN" \
        -c "INSERT INTO big SELECT n, repeat(chr(97 + n % 26), 1000) FROM generate_series(1, 100000) n" -c "VACUUM ANALYZE big"
    signal TERM pg
    signal TERM mariadb
    ;;
start)
    for s in ${*:-$all}; do start_one "$s"; done
    for s in ${*:-$all}; do up "$(port "$s")"; done
    ;;
stop) for s in ${*:-$all}; do signal TERM "$s" & done; wait ;;
kill) for s in ${*:-$all}; do signal KILL "$s" & done; wait ;;
topic)
    "$java" -cp "$kafka/libs/*" org.apache.kafka.tools.TopicCommand --bootstrap-server 127.0.0.1:18072,127.0.0.1:18073,127.0.0.1:18074 \
        --create --if-not-exists --topic "$1" --partitions "${2:-3}" --replication-factor 3 >/dev/null
    ;;
leader)
    "$java" -cp "$kafka/libs/*" org.apache.kafka.tools.TopicCommand --bootstrap-server 127.0.0.1:18072,127.0.0.1:18073,127.0.0.1:18074 \
        --describe --topic "$1" | awk '/Partition: 0/ { for (i = 1; i < NF; i++) if ($i == "Leader:") print $(i + 1) }'
    ;;
balance)
    "$java" -cp "$kafka/libs/*" org.apache.kafka.tools.LeaderElectionCommand --bootstrap-server 127.0.0.1:18072,127.0.0.1:18073,127.0.0.1:18074 \
        --election-type preferred --all-topic-partitions >/dev/null
    ;;
*) sed -n '1d;/^#/!q;p' "$self"; exit 2 ;;
esac
