#!/usr/bin/env bash
# Стенд сравнения WS-OS и Ubuntu + nginx (этап 11а): одинаковые серверы в
# одном ЦОД, те же Bun 1.4.5 и приложения (userland/js/load.js, shop.js) по
# шесть экземпляров, нагрузка wrk с генераторов там же. Итог — таблица в
# out/bench/ДАТА/table.md.
#
#   tools/hetzner-bench.sh up       создать серверы (метка wsos=bench):
#                                   wsos-bench-wsos и wsos-bench-linux (TYPE),
#                                   wsos-bench-gen0 (GEN_TYPE) и ещё EXTRA_GENS
#                                   генераторов (CX23) для сценария «много клиентов»
#   tools/hetzner-bench.sh setup    Linux: nginx, Bun (сборка под glibc той же
#                                   версии), 12 экземпляров под systemd
#                                   (tools/bench/); WS-OS: rescue и запись образа
#                                   с manifests/bench.toml; генераторы: wrk
#   tools/hetzner-bench.sh run      сценарии (SCENARIOS — через пробел, по
#                                   умолчанию все), таблица
#   tools/hetzner-bench.sh down     удалить все серверы стенда
#   tools/hetzner-bench.sh all      up, setup, run и down (down — и при ошибке)
#   tools/hetzner-bench.sh hosts    адреса серверов стенда
#   tools/hetzner-bench.sh ab       A/B на одном сервере WS-OS: каждый вариант
#                                   из VARIANTS («имя:ПЕРЕМЕННАЯ=значение,...»,
#                                   через пробел; переменные — сборки ядра)
#                                   записывается на сервер заново, затем
#                                   сценарии SCENARIOS; таблица — по вариантам.
#                                   Повтор первого варианта в конце — дрейф.
#                                   Вариант linux… — Ubuntu с nginx на том же
#                                   сервере: два сервера одного типа расходятся
#                                   до полутора раз, и сравнивать надёжно
#                                   только так.
#                                   PROFILE_SCENARIOS — сценарии, в которых
#                                   снимается профиль CPU 0 (5 с), разбор —
#                                   tools/profile.py ФАЙЛ ВАРИАНТ/kernel.elf.
#                                   Серверы должны быть (up, setup); ab-all —
#                                   up, setup генераторов, ab и down
#
# Сценарии (wrk, D секунд, по умолчанию 20; перед замером — 3 с прогрева):
#   short-c48, short-c64     GET / с keep-alive, 48 и 64 соединения
#   short-c1, short-c4, short-c16  то же с 1, 4 и 16 соединениями (пилот процессов HTTP
#                            держит не больше четырёх)
#   short-close-c1, short-close-c4  новое соединение на запрос: одно за другим
#                            и 4 одновременно
#   short-close-c48          GET / с Connection: close (новое соединение на запрос)
#                            Скорость новых соединений зависит от генератора и
#                            сети облака: между стендами — вдвое. Сравнивать
#                            только внутри одного прогона, с Ubuntu в нём же.
#   ИМЯ-prof                 тот же сценарий под другим именем: для PROFILE_SCENARIOS
#                            (профиль занимает одно ядро и меняет пропускную)
#   hash-c48                 GET /hash?n=5000000 — счёт JavaScript
#   asset1k-c48, asset64k-c48  статика: у WS-OS — кэш ответов входной точки,
#                            у nginx — файл с диска (sendfile)
#   hash-c4, asset64k-c4, asset1m-c4  то же на 4 соединениях (процесс HTTP
#                            обслуживает до четырёх): медленный ответ — /hash?n=300000,
#                            большие — 64 КиБ и 1 МиБ
#   blob64k-c4, blob64k-c48, blob1m-c4  то же мимо кэша: каждый ответ — от
#                            программы (только WS-OS против WS-OS)
#   chunked64k-c48, chunked1m-c4  ответ программы потоком, длина неизвестна
#   churn-c48                GET /churn — мусор на каждый запрос (сборка мусора)
#   shop-c48, shop-c64       смесь запросов магазина (tools/bench/shop.lua)
#   https-c4, https-c48      GET / по HTTPS с keep-alive (образ — с
#                            BENCH_MANIFEST=tools/bench/https.toml)
#   https-asset64k-c4        статика 64 КиБ по HTTPS
#   upload64k-c4, upload64k-c48, upload1m-c4, https-upload1m-c4
#                            загрузка на сервер: POST с телом 64 КиБ и 1 МиБ
#                            (tools/bench/upload.lua), тело читает приложение
#   h2-c4, h2-c16            GET / по HTTP/2 (h2load), 8 потоков на соединение
#   rate50-c4, rate200-c4, rate1000-c4  ровно столько запросов в секунду
#                            (h2load): занятость процессора при слабой нагрузке; у
#                            WS-OS по всем ядрам — PROFILE_SCENARIOS и tools/profile.py
#   https-close-c4           HTTPS, новое соединение и рукопожатие на запрос
#   short-many               GET / по 64 соединения с каждого генератора
#                            (лимит WS-OS — 64 на адрес: больше клиентов —
#                            только с разных адресов)
#   short-thousands          GET / по MANY_CONNS (800) соединений с каждого
#                            генератора; WS-OS — только со сборкой
#                            WSOS_GATEWAY_PER_IP (иначе 64 на адрес)
#
# Платные ресурсы (hel1): TYPE=ccx23 (4 выделенных ядра) — около 0,14 € в
# час, GEN_TYPE=cx43 (8 общих; нет в ЦОД — cpx42) — 0,03–0,11 €, CX23 — 0,01 €; весь стенд — около
# 0,35 € в час. `down` обязателен. Выделенных ядер у аккаунта по умолчанию —
# 8: два сервера стенда — CCX23; CCX33 (как в замерах 6 декабря) — только
# после увеличения лимита в Hetzner Console.
#   PROBE              N запросов curl посреди сценария (фазы: соединение,
#                      первый байт, всё) — в СЦЕНАРИЙ.ЦЕЛЬ.probe; до
#                      нагрузки — в СЦЕНАРИЙ.ЦЕЛЬ.probe-idle
#   NO_LINUX=1         не создавать сервер Linux (для ab и ab-all он не нужен)
#   BENCH_MANIFEST     манифест образа WS-OS (по умолчанию manifests/bench.toml;
#                      tools/bench/single.toml — одно приложение, один экземпляр)
#                      В ab манифест бывает свой у варианта: «имя:BENCH_MANIFEST=…»
#   BENCH_HOSTS        файл со строками «имя адрес» вместо поиска серверов по
#                      метке: стенд другого сценария (wsos-bench-wsos — цель,
#                      wsos-bench-gen0 — генератор). up и down его не трогают;
#                      BENCH_SERVER — имя цели в Hetzner, для варианта linux
#   NGINX_LOG=1        у варианта linux nginx ведёт журнал запросов
#   BENCH_VOLUME=1     up подключает к серверу WS-OS пустой диск на 10 ГБ: без
#                      него манифест с volume = true уходит в режим
#                      восстановления и программ не запускает
#   LINUX_CPUS=N       у варианта linux остаётся N ядер; у WS-OS то же —
#                      WSOS_MAX_CPUS=N
#   HETZNER_API_TOKEN  в окружении или в .env
#   SSH_KEY            ключ, зарегистрированный в Hetzner (~/.ssh/hetzner);
#                      он же — ключ консоли WS-OS (authorized_keys образа)
#   LOCATION           hel1 (по умолчанию), fsn1, nbg1...
set -euo pipefail
cd "$(dirname "$0")/.."
# .env не исполняется: из него берётся только значение HETZNER_API_TOKEN.
[[ -n ${HETZNER_API_TOKEN:-} || ! -f .env ]] || HETZNER_API_TOKEN=$(sed -n 's/^[[:space:]]*\(export[[:space:]]\+\)\?HETZNER_API_TOKEN=["'\'']\?\([A-Za-z0-9]*\)["'\'']\?[[:space:]]*$/\2/p' .env | tail -n 1)
[[ -n ${HETZNER_API_TOKEN:-} ]] || { echo "нет HETZNER_API_TOKEN" >&2; exit 1; }
SSH_KEY=${SSH_KEY:-$HOME/.ssh/hetzner}
TYPE=${TYPE:-ccx23}
GEN_TYPE=${GEN_TYPE:-"cx43 cpx42"}
EXTRA_GENS=${EXTRA_GENS:-3}
LOCATION=${LOCATION:-hel1}
D=${D:-20}
ALL_SCENARIOS="short-c48 short-c64 short-close-c48 hash-c48 asset1k-c48 asset64k-c48 shop-c48 shop-c64 short-many"
SCENARIOS=${SCENARIOS:-$ALL_SCENARIOS}
BUN_GLIBC=${BUN_GLIBC:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun/bun-linux-x64/bun}
# Ключи машин стенда: у нового стенда адреса и ключи новые (up), дальше — те же.
known=$PWD/out/bench/known_hosts
mkdir -p "$(dirname "$known")"
ssh_opts=(-i "$SSH_KEY" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$known" -o LogLevel=ERROR -o ConnectTimeout=10)

hapi() {
    curl --silent --show-error --fail-with-body -X "$1" -H @<(printf 'Authorization: Bearer %s\n' "$HETZNER_API_TOKEN") \
        -H "Content-Type: application/json" ${3:+--data "$3"} "https://api.hetzner.cloud/v1$2"
}

# Серверы стенда: «имя адрес» по строке, по имени.
servers() {
    if [[ -n ${BENCH_HOSTS:-} ]]; then sort "$BENCH_HOSTS"; return; fi
    hapi GET "/servers?label_selector=wsos%3Dbench&per_page=50" |
        python3 -c "import json,sys; [print(s['name'], s['public_net']['ipv4']['ip']) for s in sorted(json.load(sys.stdin)['servers'], key=lambda s: s['name'])]"
}
ip_of() { servers | awk -v n="$1" '$1 == n { print $2 }'; }
gens() { servers | awk '$1 ~ /^wsos-bench-gen/ { print $2 }'; }
# Система на адресе сменилась по команде сценария — ключ хоста у неё новый.
forget_host() { ssh-keygen -q -R "$1" -f "$known" >/dev/null 2>&1 || true; }
on() { local h=$1; shift; ssh "${ssh_opts[@]}" "root@$h" "$@"; }
wait_ssh() {
    for _ in $(seq 60); do
        on "$1" true 2>/dev/null && return 0
        sleep 5
    done
    echo "$1: нет SSH за 5 минут" >&2
    return 1
}

create() { # create ИМЯ ТИП [ЗАПАСНОЙ_ТИП...] — уже есть: не создаётся
    local name=$1 fp key t out
    shift
    [[ -n $(ip_of "$name") ]] && { echo "есть $name"; return 0; }
    fp=$(ssh-keygen -E md5 -lf "$SSH_KEY" | cut -d' ' -f2 | sed 's/^MD5://')
    key=$(hapi GET /ssh_keys | python3 -c "import json,sys; print(next(k['id'] for k in json.load(sys.stdin)['ssh_keys'] if k['fingerprint'] == sys.argv[1]))" "$fp")
    # Типа в ЦОД сейчас нет (resource_unavailable) — следующий из списка.
    for t in "$@"; do
        if out=$(hapi POST /servers "{\"name\":\"$name\",\"server_type\":\"$t\",\"location\":\"$LOCATION\",\"image\":\"ubuntu-24.04\",\"ssh_keys\":[$key],\"labels\":{\"wsos\":\"bench\"}}" 2>&1); then
            echo "создан $name ($t, $LOCATION)"
            return 0
        fi
        echo "$name: $t — $(sed -n 's/.*"message": *"\([^"]*\)".*/\1/p' <<<"$out" | head -1)" >&2
    done
    return 1
}

create_volume() {
    local server out
    [[ -z $(volume_ids) ]] || { echo "есть диск"; return 0; }
    server=$(hapi GET "/servers?name=wsos-bench-wsos" | python3 -c "import json,sys; print(json.load(sys.stdin)['servers'][0]['id'])")
    # Сервер ещё создаётся — к нему не подключить (locked).
    for _ in $(seq 24); do
        out=$(hapi POST /volumes "{\"name\":\"wsos-bench-$(date +%s)\",\"size\":10,\"server\":$server,\"automount\":false,\"labels\":{\"wsos\":\"bench\"}}" 2>&1) &&
            { echo "создан диск 10 ГБ"; return 0; }
        sleep 5
    done
    echo "диск не создан: $(sed -n 's/.*"message": *"\([^"]*\)".*/\1/p' <<<"$out" | head -1)" >&2
    return 1
}
volume_ids() {
    hapi GET "/volumes?label_selector=wsos%3Dbench&per_page=50" | python3 -c "import json,sys; [print(v['id']) for v in json.load(sys.stdin)['volumes']]"
}

up() {
    [[ -z ${BENCH_HOSTS:-} ]] || { echo "BENCH_HOSTS: стенд уже есть" >&2; return 1; }
    # Стенды, забытые прежними прогонами: платные.
    HETZNER_API_TOKEN=$HETZNER_API_TOKEN python3 -I tools/hetzner-sweep.py delete --hours "${HETZNER_SWEEP_HOURS:-6}" ||
        echo "ВНИМАНИЕ: уборка забытых стендов не удалась" >&2
    [[ -n $(ip_of wsos-bench-wsos) ]] || rm -f "$known"
    # Создано наполовину (лимит, нет типа в ЦОД) — убрать созданное.
    # WS-OS и Linux — только один тип (сравнение на одинаковом железе).
    if ! { create wsos-bench-wsos "$TYPE" && { [[ ${NO_LINUX:-0} == 1 ]] || create wsos-bench-linux "$TYPE"; }; }; then
        echo "up не удался: удаляю созданное" >&2
        down
        return 1
    fi
    create wsos-bench-gen0 $GEN_TYPE || { down; return 1; }
    for ((i = 1; i <= EXTRA_GENS; i++)); do
        create "wsos-bench-gen$i" cx23 cx33 cpx22 || { down; return 1; }
    done
    if [[ ${BENCH_VOLUME:-0} == 1 ]]; then create_volume || { down; return 1; }; fi
    sleep 15
    while read -r _ ip; do
        wait_ssh "$ip"
    done < <(servers)
    servers
}

# Самоподписанный P-256 на время стенда (сценарии https-* и h2-*), общий у
# WS-OS и nginx.
bench_cert() {
    local certs=out/bench/tls
    mkdir -p "$certs"
    [[ -f $certs/cert.pem ]] || openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 7 \
        -subj /CN=wsos-bench -keyout "$certs/key.pem" -out "$certs/cert.pem" 2>/dev/null
}

# Сервер WS-OS — снова с Ubuntu: вариант linux в ab.
rebuild_linux() {
    local id ip
    id=$(hapi GET "/servers?name=${BENCH_SERVER:-wsos-bench-wsos}" | python3 -c "import json,sys; print(json.load(sys.stdin)['servers'][0]['id'])")
    ip=$(ip_of wsos-bench-wsos)
    hapi POST "/servers/$id/actions/rebuild" '{"image":"ubuntu-24.04"}' >/dev/null
    sleep 20
    for _ in $(seq 60); do
        forget_host "$ip" # до переустановки могла ответить прежняя система
        [[ $(on "$ip" 'lsb_release -is; systemctl is-system-running --wait' 2>/dev/null | head -1) == Ubuntu ]] && return 0
        sleep 5
    done
    echo "$ip: Ubuntu не поднялась за 5 минут" >&2
    return 1
}

setup_linux() { # setup_linux [ИМЯ_СЕРВЕРА]
    local ip
    bench_cert
    ip=$(ip_of "${1:-wsos-bench-linux}")
    [[ -x $BUN_GLIBC ]] || { echo "нет $BUN_GLIBC (Bun под glibc той же версии, что в образе)" >&2; exit 1; }
    on "$ip" "mkdir -p /opt/bench && DEBIAN_FRONTEND=noninteractive apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y nginx python3 >/dev/null"
    scp "${ssh_opts[@]}" -q "$BUN_GLIBC" "root@$ip:/usr/local/bin/bun"
    scp "${ssh_opts[@]}" -q userland/js/load.js userland/js/shop.js tools/bench/run.sh tools/bench/asset.py "root@$ip:/opt/bench/"
    on "$ip" "mkdir -p -m 700 /etc/nginx/tls"
    scp "${ssh_opts[@]}" -q out/bench/tls/cert.pem out/bench/tls/key.pem "root@$ip:/etc/nginx/tls/"
    scp "${ssh_opts[@]}" -q tools/bench/nginx.conf "root@$ip:/etc/nginx/nginx.conf"
    scp "${ssh_opts[@]}" -q tools/bench/bench@.service "root@$ip:/etc/systemd/system/bench@.service"
    [[ ${NGINX_LOG:-0} != 1 ]] || on "$ip" "sed -i 's|access_log off;|access_log /var/log/nginx/access.log;|' /etc/nginx/nginx.conf"
    # После установки: apt на одном ядре идёт вдвое дольше.
    [[ -z ${LINUX_CPUS:-} ]] || on "$ip" "for ((c = $LINUX_CPUS; c < $(on "$ip" nproc); c++)); do echo 0 >/sys/devices/system/cpu/cpu\$c/online; done"
    on "$ip" bash -s <<'EOF'
set -e
chmod 755 /usr/local/bin/bun /opt/bench /opt/bench/run.sh && chmod 644 /opt/bench/*.js /opt/bench/asset.py
python3 -I /opt/bench/asset.py /var/www/bench/asset 1 64 1024
systemctl daemon-reload
for p in 3001 3002 3003 3004 3005 3006; do systemctl enable -q --now "bench@load-$p"; done
for p in 4001 4002 4003 4004 4005 4006; do systemctl enable -q --now "bench@shop-$p"; done
nginx -t -q
systemctl restart nginx
sleep 3
curl -sf localhost:3000/ >/dev/null || { echo "load не отвечает" >&2; exit 1; }
curl -sf localhost:4000/health >/dev/null || { echo "shop не отвечает" >&2; exit 1; }
curl -sf localhost:3000/asset/64 | wc -c
echo "linux: nginx $(nginx -v 2>&1 | cut -d/ -f2), bun $(/usr/local/bin/bun --version), $(nproc) ядер"
EOF
}

setup_wsos() {
    local ip fw manifest=${BENCH_MANIFEST:-manifests/bench.toml}
    ip=$(ip_of wsos-bench-wsos)
    SSH_KEY=$SSH_KEY tools/hetzner.sh rescue "$ip"
    fw=$(SSH_KEY=$SSH_KEY tools/hetzner.sh probe "$ip" | sed -n 's/^== прошивка: //p')
    fw=$([[ $fw == UEFI ]] && echo uefi || echo bios)
    # Подтверждение записи у hetzner.sh — адрес сервера: стенд создан этим
    # сценарием, диск — только что выданный.
    local tls=()
    if grep -q '/bin/wsos-tls' "$manifest"; then
        bench_cert
        tls=(WSOS_TLS_CERT=out/bench/tls/cert.pem WSOS_TLS_KEY=out/bench/tls/key.pem)
    fi
    # Отпечаток ключа rescue не сверяется (RESCUE_TOFU): сервер живёт минуты,
    # настоящих секретов в образе нет, ключ хоста — одноразовый (WSOS_SSH_DIR).
    export WSOS_SSH_DIR=$PWD/out/bench/ssh WSOS_SECRETS_DIR=$PWD/out/bench/secrets
    if [[ ! -f $WSOS_SSH_DIR/host_ed25519 ]]; then
        (umask 077 && mkdir -p "$WSOS_SSH_DIR" "$WSOS_SECRETS_DIR" &&
            ssh-keygen -q -t ed25519 -N '' -f "$WSOS_SSH_DIR/host_ed25519")
    fi
    ssh-keygen -y -f "$SSH_KEY" >"$WSOS_SSH_DIR/authorized_keys"
    echo "$ip" | env "${tls[@]}" RESCUE_TOFU=1 SSH_KEY=$SSH_KEY BUN=1 APP=load.js MANIFEST=$manifest tools/hetzner.sh deploy "$ip" server "$fw"
    for _ in $(seq 60); do
        curl -sf --max-time 3 "http://$ip:3000/" >/dev/null && { ! grep -q '^port = 4000' "$manifest" || curl -sf --max-time 3 "http://$ip:4000/health" >/dev/null; } && break
        sleep 5
    done
    curl -sf --max-time 5 "http://$ip:3000/asset/64" | wc -c || {
        forget_host "$ip"
        echo "WS-OS на $ip не ответила за 5 минут; консоль: $(on "$ip" log </dev/null 2>&1 | grep -a WARNING | tail -3)" >&2
        return 1
    }
    # Ключ WS-OS известен: он из образа.
    forget_host "$ip"
    echo "$ip $(cut -d' ' -f1,2 "$WSOS_SSH_DIR/host_ed25519.pub")" >>"$known"
    echo "wsos: $(on "$ip" version </dev/null), $(on "$ip" metrics </dev/null | awk '$1 == "cpus" { print $2 }') ядер"
}

setup_gens() {
    local ip
    for ip in $(gens); do
        on "$ip" "DEBIAN_FRONTEND=noninteractive apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y wrk nghttp2-client >/dev/null && sysctl -qw net.ipv4.ip_local_port_range='10000 65000'"
        scp "${ssh_opts[@]}" -q tools/bench/shop.lua "root@$ip:/root/shop.lua"
        scp "${ssh_opts[@]}" -q tools/bench/upload.lua "root@$ip:/root/upload.lua"
        echo "генератор $ip: $(on "$ip" nproc) ядер"
    done
}

# Простой процессора сервера в середине прогона: доля времени всех ядер в `hlt`
# за 5 с, у обеих систем. Активное ожидание у WS-OS — занятость.
cpu_idle() { # cpu_idle ЦЕЛЬ АДРЕС
    if [[ $1 == wsos ]]; then
        { on "$2" metrics </dev/null; sleep 5; on "$2" metrics </dev/null; } |
            awk '$1 == "cpu_total_us" { t = $2 - p; p = $2 } $1 == "cpu_sleep_us" { s = $2 - q; q = $2 } END { printf "%.0f\n", 100 * s / t }'
    else
        on "$2" 'a=$(head -1 /proc/stat); sleep 5; b=$(head -1 /proc/stat); echo "$a" "$b"' |
            awk '{ t1 = 0; for (i = 2; i <= 11; i++) t1 += $i; i1 = $5 + $6; t2 = 0; for (i = 13; i <= 22; i++) t2 += $i; i2 = $16 + $17; printf "%.0f\n", 100 * (i2 - i1) / (t2 - t1) }'
    fi
}

syn_retrans() { # syn_retrans АДРЕСА: сумма счётчиков генераторов
    local g
    for g in $1; do on "$g" "nstat -asz TcpExtTCPSynRetrans" </dev/null; done | awk '/SynRetrans/ { s += $2 } END { print s + 0 }'
}

scenario() { # scenario ИМЯ ЦЕЛЬ АДРЕС КАТАЛОГ
    local name=$1 target=$2 ip=$3 dir=$4 port=3000 path=/ conns=48 extra=() tail=() many=0 h2=0 rate=0
    case ${name%-prof} in
    short-c48) ;;
    short-c64) conns=64 ;;
    short-c1) conns=1 ;;
    short-c4) conns=4 ;;
    short-c16) conns=16 ;;
    short-close-c1) conns=1 extra=(-H "Connection: close") ;;
    short-close-c4) conns=4 extra=(-H "Connection: close") ;;
    short-close-c48) extra=(-H "Connection: close") ;;
    hash-c48) path="/hash?n=5000000" ;;
    asset1k-c48) path=/asset/1 ;;
    asset64k-c48) path=/asset/64 ;;
    hash-c4) conns=4 path="/hash?n=300000" ;;
    asset64k-c4) conns=4 path=/asset/64 ;;
    asset1m-c4) conns=4 path=/asset/1024 ;;
    blob64k-c4) conns=4 path=/blob/64 ;;
    blob64k-c48) path=/blob/64 ;;
    blob1m-c4) conns=4 path=/blob/1024 ;;
    chunked64k-c48) path=/chunked/64 ;;
    chunked1m-c4) conns=4 path=/chunked/1024 ;;
    churn-c48) path=/churn ;;
    shop-c48) port=4000 extra=(-s /root/shop.lua) ;;
    shop-c64) port=4000 conns=64 extra=(-s /root/shop.lua) ;;
    https-c4) port=443 conns=4 ;;
    https-c48) port=443 ;;
    https-close-c4) port=443 conns=4 extra=(-H "Connection: close") ;;
    upload64k-c4) conns=4 path=/sink extra=(-s /root/upload.lua) tail=(-- 64) ;;
    upload64k-c48) path=/sink extra=(-s /root/upload.lua) tail=(-- 64) ;;
    upload1m-c4) conns=4 path=/sink extra=(-s /root/upload.lua) tail=(-- 1024) ;;
    https-upload1m-c4) port=443 conns=4 path=/sink extra=(-s /root/upload.lua) tail=(-- 1024) ;;
    https-asset64k-c4) port=443 conns=4 path=/asset/64 ;;
    h2-c4) port=443 conns=4 h2=8 ;;
    h2-c16) port=443 conns=16 h2=8 ;;
    rate50-c4) conns=4 rate=50 ;;
    rate200-c4) conns=4 rate=200 ;;
    rate1000-c4) conns=4 rate=1000 ;;
    short-many) conns=64 many=1 ;;
    short-thousands) conns=${MANY_CONNS:-800} many=1 ;;
    *) echo "нет сценария $name" >&2; return 1 ;;
    esac
    local url="http://$ip:$port$path" hosts
    [[ $port == 443 ]] && url="https://$ip$path"
    if ((many)); then hosts=$(gens); else hosts=$(gens | head -1); fi
    local first
    first=$(head -1 <<<"$hosts")
    if [[ -n ${PROBE:-} && ${extra[0]:-} != -s ]]; then
        on "$first" "for i in \$(seq $PROBE); do curl -s -o /dev/null ${extra[*]@Q} -w '%{time_connect} %{time_starttransfer} %{time_total}\n' '$url'; done" \
            >"$dir/$name.$target.probe-idle" 2>/dev/null || true
    fi
    on "$first" "wrk -t$((conns < 2 ? 1 : 2)) -c$((conns < 16 ? conns : 16)) -d3s ${extra[*]@Q} '$url' ${tail[*]} >/dev/null"
    [[ $target == wsos ]] && on "$ip" metrics </dev/null >"$dir/$name.$target.before" 2>/dev/null || true
    # LOCKS=1: блокировки ядра за сценарий.
    [[ $target == wsos && ${LOCKS:-0} == 1 ]] && on "$ip" locks reset </dev/null >/dev/null 2>&1 || true
    # Повторы SYN на генераторах: потерянный SYN держит соединение секунду, и
    # скорость новых соединений падает при простаивающем сервере. wrk считает
    # задержку без времени соединения и этого не показывает.
    local syn i=0 pids=()
    syn=$(syn_retrans "$hosts")
    for g in $hosts; do
        local t
        t=$(on "$g" nproc)
        ((t > conns)) && t=$conns
        if ((rate)); then
            # Время каждого запроса — в журнале h2load: начало, код, мкс.
            on "$g" "rm -f rate.log; h2load --h1 -t1 -c$conns --rps=$((rate / conns)) -D$D --log-file=rate.log '$url' >/dev/null; sort -n -k3 rate.log" 2>&1 | awk -v d="$D" '
                { t[NR] = $3; if ($2 != 200) bad++ }
                END { printf "Requests/sec: %.1f\n 50%% %.3fms\n 99%% %.3fms\nNon-2xx or 3xx responses: %d\n", NR / d, t[int((NR + 1) / 2)] / 1000, t[int(NR * 0.99)] / 1000, bad }
            ' >"$dir/$name.$target.$i.txt" &
        elif ((h2)); then
            # Вывод h2load — строками wrk для table.py; медианы у h2load нет,
            # на её месте — среднее.
            on "$g" "h2load -t$t -c$conns -m$h2 -D$D '$url'" 2>&1 | awk '
                { print }
                /^finished in/ { sub(/,.*/, "", $4); rps = $4 }
                /^status codes:/ { ok = $3 }
                /^requests:/ { bad = $10 + $12 }
                /^time for request:/ { mean = $6 }
                END { print "Requests/sec: " rps; print " 50% " mean; print "Non-2xx or 3xx responses: " bad }
            ' >"$dir/$name.$target.$i.txt" &
        else
            on "$g" "wrk -t$t -c$conns -d${D}s --latency ${extra[*]@Q} '$url' ${tail[*]}" >"$dir/$name.$target.$i.txt" 2>&1 &
        fi
        pids+=($!)
        i=$((i + 1))
    done
    sleep $((D / 2 - 2))
    cpu_idle "$target" "$ip" >"$dir/$name.$target.cpu" 2>/dev/null || true
    [[ $target == wsos ]] && on "$ip" syscalls </dev/null >"$dir/$name.$target.syscalls" 2>/dev/null || true
    # PROBE=N: N запросов curl с первого генератора посреди нагрузки, по
    # фазам: соединение, первый байт, всё (с), — где ждёт запрос.
    if [[ -n ${PROBE:-} && ${extra[0]:-} != -s ]]; then
        on "$first" "for i in \$(seq $PROBE); do curl -s -o /dev/null ${extra[*]@Q} -w '%{time_connect} %{time_starttransfer} %{time_total}\n' '$url'; done" \
            >"$dir/$name.$target.probe" 2>/dev/null || true
    fi
    # Профиль ядер (ssh HOST profile) в середине сценария из PROFILE_SCENARIOS;
    # номера программ — в .ps.
    if [[ $target == wsos && " ${PROFILE_SCENARIOS:-} " == *" $name "* ]]; then
        on "$ip" profile 5 all </dev/null >"$dir/$name.$target.profile" 2>/dev/null || true
        on "$ip" ps </dev/null >"$dir/$name.$target.ps" 2>/dev/null || true
    fi
    # Отказ wrk на одном генераторе (например, «Connection refused») — в его
    # выводе, прогон идёт дальше.
    local pid
    for pid in "${pids[@]}"; do wait "$pid" || true; done
    [[ $target == wsos ]] && on "$ip" metrics </dev/null >"$dir/$name.$target.metrics" 2>/dev/null || true
    [[ $target == wsos && ${LOCKS:-0} == 1 ]] && on "$ip" locks </dev/null >"$dir/$name.$target.locks" 2>/dev/null || true
    local rps
    rps=$(grep -h "Requests/sec" "$dir/$name.$target".*.txt | awk '{ s += $2 } END { printf "%.0f", s }')
    syn=$(($(syn_retrans "$hosts") - syn))
    echo "$syn" >"$dir/$name.$target.syn-retrans"
    echo "  $name $target: $rps запросов/с, повторов SYN $syn"
}

run() {
    local wsos linux dir
    wsos=$(ip_of wsos-bench-wsos)
    linux=$(ip_of wsos-bench-linux)
    [[ -n $wsos && -n $linux && -n $(gens) ]] || { echo "стенда нет: tools/hetzner-bench.sh up && setup" >&2; exit 1; }
    dir=out/bench/$(date +%Y%m%d-%H%M)
    mkdir -p "$dir"
    {
        echo "WS-OS $(git rev-parse --short HEAD 2>/dev/null || echo "без git"), $TYPE, $LOCATION, генераторы: $GEN_TYPE + $EXTRA_GENS × cx23, wrk ${D} с"
        on "$linux" 'echo "Linux: $(lsb_release -ds), ядро $(uname -r), nginx $(nginx -v 2>&1 | cut -d/ -f2), bun $(/usr/local/bin/bun --version)"'
    } >"$dir/env.txt"
    # Цели по очереди в каждом сценарии: дрейф машин за прогон — поровну.
    for s in $SCENARIOS; do
        scenario "$s" wsos "$wsos" "$dir"
        scenario "$s" linux "$linux" "$dir"
    done
    {
        cat "$dir/env.txt"
        echo
        python3 -I tools/bench/table.py "$dir" $SCENARIOS
    } >"$dir/table.md"
    echo
    cat "$dir/table.md"
    echo
    echo "сырые выводы wrk и таблица — $dir"
}

ab() {
    local wsos dir v name vars s
    wsos=$(ip_of wsos-bench-wsos)
    [[ -n $wsos && -n $(gens) ]] || { echo "стенда нет: tools/hetzner-bench.sh up && setup" >&2; exit 1; }
    [[ -n ${VARIANTS:-} ]] || { echo "нет VARIANTS" >&2; exit 1; }
    dir=out/bench/ab-$(date +%Y%m%d-%H%M)
    mkdir -p "$dir"
    echo "WS-OS $(git rev-parse --short HEAD 2>/dev/null || echo "без git"), $TYPE, $LOCATION, wrk ${D} с, один сервер WS-OS" >"$dir/env.txt"
    local i=0
    for v in $VARIANTS; do
        name=${v%%:*}.$i
        vars=${v#*:}
        [[ $vars == "$v" ]] && vars=
        echo "== вариант $name: ${vars:-по умолчанию}"
        echo "$name ${vars:-по умолчанию}" >>"$dir/variants.txt"
        mkdir -p "$dir/$name"
        if [[ $name == linux* ]]; then
            rebuild_linux
            (
                IFS=, read -ra kv <<<"$vars"
                for a in "${kv[@]}"; do export "${a?}"; done
                setup_linux wsos-bench-wsos
            )
            for s in $SCENARIOS; do
                scenario "$s" linux "$wsos" "$dir/$name"
            done
            i=$((i + 1))
            continue
        fi
        (
            IFS=, read -ra kv <<<"$vars"
            for a in "${kv[@]}"; do export "${a?}"; done
            setup_wsos
        )
        # ELF ядра этого варианта — для tools/profile.py.
        cp "$(source tools/env.sh && echo "$WSOS_TARGET_DIR")/x86_64-unknown-none/release/wsos-kernel" "$dir/$name/kernel.elf"
        for s in $SCENARIOS; do
            scenario "$s" wsos "$wsos" "$dir/$name"
        done
        i=$((i + 1))
    done
    {
        cat "$dir/env.txt"
        echo
        python3 -I tools/bench/table.py --ab "$dir" $SCENARIOS
    } >"$dir/table.md"
    echo
    cat "$dir/table.md"
    echo
    echo "сырые выводы wrk и таблица — $dir"
}

down() {
    local ids
    [[ -z ${BENCH_HOSTS:-} ]] || { echo "стенд чужой (BENCH_HOSTS): удаляет его сценарий" >&2; return 1; }
    ids=$(hapi GET "/servers?label_selector=wsos%3Dbench&per_page=50" | python3 -c "import json,sys; [print(s['id']) for s in json.load(sys.stdin)['servers']]")
    for id in $ids; do
        hapi DELETE "/servers/$id" >/dev/null && echo "удалён сервер $id"
    done
    [[ -n $ids ]] || echo "серверов стенда нет"
    # Диск отключается вместе с сервером, но не сразу.
    local rc=0
    for id in $(volume_ids); do
        for _ in $(seq 24); do
            hapi DELETE "/volumes/$id" >/dev/null 2>&1 && echo "удалён диск $id" && continue 2
            sleep 5
        done
        echo "диск $id не удалён: он платный" >&2
        rc=1
    done
    return $rc
}

case ${1:-} in
up) up ;;
setup)
    setup_gens
    setup_linux
    setup_wsos
    ;;
run) run ;;
down) down ;;
hosts) servers ;;
ab) ab ;;
ab-all)
    trap down EXIT
    up
    setup_gens
    ab
    ;;
all)
    trap down EXIT
    up
    setup_gens
    setup_linux
    setup_wsos
    run
    ;;
*) sed -n '1d;/^#/!q;p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
