#!/usr/bin/env bash
# Долговечность тома и процедура «машина умерла» на
# настоящих серверах Hetzner Cloud (этапы 16 и 17).
#
#   tools/hetzner-recovery.sh all    up, power, dead и down (down — и при ошибке)
#   tools/hetzner-recovery.sh up     сервер, пустой Hetzner Volume и постоянный
#                                    IPv4; образ с manifests/volume.toml
#   tools/hetzner-recovery.sh power  CUTS раз (8): вставки SQLite (WAL,
#                                    synchronous=FULL) в WRITERS соединений (4),
#                                    посреди них — выключение через API (poweroff
#                                    и poweron, через раз — reset); после загрузки
#                                    integrity_check и каждая подтверждённая строка
#   tools/hetzner-recovery.sh dead   выгрузка тома; сервер и диск удаляются;
#                                    новый сервер с тем же адресом и пустым
#                                    диском, образ, загрузка выгрузки — с
#                                    временем каждого шага. Затем второй случай:
#                                    умер только сервер, диск переключается
#   STORE=db tools/hetzner-recovery.sh all   up, power и down с базой в хранилище
#                                    /db; в конце — время
#                                    записи подряд и выгрузки на ходу
#   tools/hetzner-recovery.sh down   удалить всё, что создал сценарий
#
# Ресурсы помечены wsos=recovery; сценарий трогает только их. Платно: сервер
# CX23, диск 10 ГБ и адрес — вместе около 0,02 € за прогон. `down` обязателен.
#   HETZNER_API_TOKEN  в окружении или в .env
#   SSH_KEY            ключ rescue-системы, зарегистрированный в Hetzner
#                      (~/.ssh/hetzner); ключи самой WS-OS создаются на прогон
#   LOCATION           hel1
set -euo pipefail
cd "$(dirname "$0")/.."
[[ -n ${HETZNER_API_TOKEN:-} || ! -f .env ]] || HETZNER_API_TOKEN=$(sed -n 's/^[[:space:]]*\(export[[:space:]]\+\)\?HETZNER_API_TOKEN=["'\'']\?\([A-Za-z0-9]*\)["'\'']\?[[:space:]]*$/\2/p' .env | tail -n 1)
[[ -n ${HETZNER_API_TOKEN:-} ]] || { echo "нет HETZNER_API_TOKEN" >&2; exit 1; }
export HETZNER_API_TOKEN
export SSH_KEY=${SSH_KEY:-$HOME/.ssh/hetzner}
LOCATION=${LOCATION:-hel1}
TYPES=${TYPES:-"cx23 cx33 cpx22"}
CUTS=${CUTS:-8}
WRITERS=${WRITERS:-4}
label=wsos%3Drecovery
STORE=${STORE:-data}
[[ $STORE == data || $STORE == db ]] || { echo "STORE: data или db" >&2; exit 2; }
work=$PWD/out/hetzner-recovery
source tools/env.sh
mkdir -p "$work"

hapi() {
    curl --silent --show-error --fail-with-body -X "$1" -H @<(printf 'Authorization: Bearer %s\n' "$HETZNER_API_TOKEN") \
        -H "Content-Type: application/json" ${3:+--data "$3"} "https://api.hetzner.cloud/v1$2"
}
field() { python3 -I -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
ids() { hapi GET "/$1?label_selector=$label&per_page=50" | field "' '.join(str(x['id']) for x in d['$1'])"; }
say() { echo "[$(date +%T)] $*"; }
die() { echo "FAIL hetzner-recovery: $*" >&2; exit 1; }
# Значения окружения идут в JSON запросов строкой: только имена (аудит
# 2026-12-17, P2-L6). Выражения field() — константы этого скрипта.
[[ $LOCATION =~ ^[a-z0-9-]+$ ]] || die "LOCATION: имя площадки Hetzner"
for t in $TYPES; do [[ $t =~ ^[a-z0-9-]+$ ]] || die "TYPES: имена типов серверов"; done
action() { # action ПУТЬ [JSON] — запустить и дождаться
    local out id status
    out=$(hapi POST "$1" "${2:-{\}}" 2>&1) ||
        die "$1: $(sed -n 's/.*"message": *"\([^"]*\)".*/\1/p' <<<"$out" | head -1)"
    id=$(field "d['action']['id']" <<<"$out")
    for _ in $(seq 120); do
        status=$(hapi GET "/actions/$id" | field "d['action']['status']")
        [[ $status != success ]] || return 0
        [[ $status != error ]] || die "$1: ошибка действия $id"
        sleep 1
    done
    die "$1: действие $id не закончилось"
}

address() { hapi GET "/primary_ips?label_selector=$label" | field "d['primary_ips'][0]['ip']"; }
create_server() { # create_server — сервер на постоянном адресе
    local fp key t out
    local ip # номер адреса, не сам адрес
    fp=$(ssh-keygen -E md5 -lf "$SSH_KEY" | cut -d' ' -f2 | sed 's/^MD5://')
    key=$(hapi GET /ssh_keys | python3 -I -c "import json,sys; print(next(k['id'] for k in json.load(sys.stdin)['ssh_keys'] if k['fingerprint'] == sys.argv[1]))" "$fp")
    ip=$(ids primary_ips)
    # Адрес удалённого сервера освобождается не сразу.
    for _ in $(seq 60); do
        [[ $(hapi GET "/primary_ips/$ip" | field "d['primary_ip']['assignee_id']") != None ]] || break
        sleep 1
    done
    for t in $TYPES; do
        if out=$(hapi POST /servers "{\"name\":\"wsos-recovery\",\"server_type\":\"$t\",\"location\":\"$LOCATION\",\"image\":\"ubuntu-24.04\",\"ssh_keys\":[$key],\"labels\":{\"wsos\":\"recovery\"},\"public_net\":{\"enable_ipv4\":true,\"enable_ipv6\":false,\"ipv4\":$ip}}" 2>&1); then
            server=$(field "d['server']['id']" <<<"$out")
            say "сервер $server ($t, $LOCATION)"
            return 0
        fi
        echo "$t — $(sed -n 's/.*"message": *"\([^"]*\)".*/\1/p' <<<"$out" | head -1)" >&2
    done
    die "сервер не создан"
}
create_volume() { # create_volume — пустой диск 10 ГБ у сервера $server
    local out
    out=$(hapi POST /volumes "{\"name\":\"wsos-recovery-$(date +%s)\",\"size\":10,\"server\":$server,\"automount\":false,\"labels\":{\"wsos\":\"recovery\"}}")
    volume=$(field "d['volume']['id']" <<<"$out")
    say "диск $volume"
}
wait_server() { # пока сервер создаётся, действия над ним заперты
    for _ in $(seq 120); do
        [[ $(hapi GET "/servers/$server" | field "d['server']['status'] + str(d['server']['locked'])") != runningFalse ]] || return 0
        sleep 1
    done
    die "сервер $server не запустился"
}

export WSOS_SSH_DIR=$work/ssh WSOS_SECRETS_DIR=$work/secrets
keys() {
    mkdir -p "$WSOS_SSH_DIR" "$WSOS_SECRETS_DIR"
    [[ -f $WSOS_SSH_DIR/client ]] || {
        ssh-keygen -q -t ed25519 -N '' -f "$WSOS_SSH_DIR/host_ed25519"
        ssh-keygen -q -t ed25519 -N '' -f "$WSOS_SSH_DIR/client"
        cp "$WSOS_SSH_DIR/client.pub" "$WSOS_SSH_DIR/authorized_keys"
    }
    echo "* $(cut -d' ' -f1,2 "$WSOS_SSH_DIR/host_ed25519.pub")" >"$WSOS_SSH_DIR/known_hosts"
}
export WSOS_SSH_KEY=$work/ssh/client WSOS_KNOWN_HOSTS=$work/ssh/known_hosts
console() {
    timeout 120 ssh -F /dev/null -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$WSOS_KNOWN_HOSTS" \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=10 -i "$WSOS_SSH_KEY" "wsos@$ip" "$@"
}
app() { curl --silent --show-error --fail-with-body --max-time 60 "http://$ip:3000$1"; }
alive() {
    for _ in $(seq 300); do
        curl --silent --fail --max-time 2 "http://$ip:3000/volume" >/dev/null 2>&1 && return 0
        sleep 1
    done
    die "приложение не отвечает"
}
deploy() {
    local manifest=manifests/volume.toml
    if [[ $STORE == db ]]; then
        manifest=out/hetzner-recovery/db.toml
        sed 's/^volume = true$//; s|^profile = "bun"$|&\ndb = true\nenv = ["STORE_DIR=/db"]|' manifests/volume.toml >"$manifest"
    fi
    tools/hetzner.sh rescue "$ip" | sed 's/^/    /'
    say "rescue готова"
    # Стенд на минуты, ключи и данные одноразовые: ключ rescue — без сверки.
    echo "$ip" | RESCUE_TOFU=1 BUN=1 APP=volume.js MANIFEST=$manifest tools/hetzner.sh deploy "$ip" server bios | sed 's/^/    /'
    say "образ записан"
    alive
    say "приложение отвечает"
}
load_state() {
    server=$(ids servers)
    volume=$(ids volumes)
    ip=$(address)
    [[ -n $server && -n $volume && -n $ip ]] || die "нет стенда: сначала up"
}

up() {
    # Стенды, забытые прежними прогонами: платные.
    HETZNER_API_TOKEN=$HETZNER_API_TOKEN python3 -I tools/hetzner-sweep.py delete --hours "${HETZNER_SWEEP_HOURS:-6}" ||
        echo "ВНИМАНИЕ: уборка забытых стендов не удалась" >&2
    keys
    [[ -z $(ids servers)$(ids volumes)$(ids primary_ips) ]] || die "стенд уже есть: сначала down"
    local dc out
    # Адрес привязан к месту, а не к серверу: переживает его удаление.
    out=$(hapi POST /primary_ips "{\"name\":\"wsos-recovery\",\"type\":\"ipv4\",\"assignee_type\":\"server\",\"auto_delete\":false,\"location\":\"$LOCATION\",\"labels\":{\"wsos\":\"recovery\"}}") ||
        die "адрес: $out"
    ip=$(address)
    create_server
    wait_server
    create_volume
    deploy
    console "$([[ $STORE == db ]] && echo db || echo volume status)" </dev/null
    # Часы: сверка по SNTP на настоящей сети (kernel/src/clock.rs).
    sleep 20
    console time </dev/null
}

power() {
    load_state
    app /init >/dev/null || die "/init"
    local cut total=0 t0
    for ((cut = 1; cut <= CUTS; cut++)); do
        python3 -I tools/hetzner-recovery-writer.py "$ip" "$WRITERS" "$cut" "$work/acked.$cut" &
        local writer=$!
        sleep "$((3 + RANDOM % 4)).$((RANDOM % 10))"
        local how=poweroff
        ((cut % 2)) || how=reset
        t0=$SECONDS
        action "/servers/$server/actions/$how"
        wait "$writer" || die "вставки: ошибка"
        [[ $how == reset ]] || action "/servers/$server/actions/poweron"
        alive
        local up=$((SECONDS - t0)) n=0 from to got check
        check=$(app /check)
        [[ $check == ok ]] || die "сбой $cut ($how): integrity_check: $check"
        while read -r from to; do
            got=$(number "$(app "/count?from=$from&to=$to")") || die "/count"
            ((got == to - from + 1)) || die "сбой $cut ($how): подтверждены $from..$to, на месте $got"
            n=$((n + got))
        done <"$work/acked.$cut"
        ((n > 0)) || die "сбой $cut: ни одной вставки"
        total=$((total + n))
        say "сбой $cut ($how): подтверждено $n, все на месте, integrity_check ok, до ответа $up с"
        # Три аварийные загрузки за час — режим восстановления.
        console boot clear </dev/null >/dev/null || die "boot clear"
    done
    echo "ok   $CUTS выключений питания через API: подтверждённых строк $total, все на месте"
    [[ $STORE == data ]] || speed
    console metrics </dev/null | grep -E "^(db_[a-z_]*|vol_commits|vol_commit_us_max|vol_errors|vol_flushes) " || true
}

# Время транзакции, выгрузка, пока идут вставки, и её загрузка обратно.
speed() {
    local t0 rows size
    say "транзакции по одной: $(app '/bench?n=500')"
    rows=$(app /count)
    python3 -I tools/hetzner-recovery-writer.py "$ip" "$WRITERS" 90 "$work/acked.speed" &
    local writer=$!
    t0=$(date +%s%N)
    console db export </dev/null >"$work/db.tar" || die "db export"
    t0=$((($(date +%s%N) - t0) / 1000000))
    size=$(stat -c %s "$work/db.tar")
    tail -c 1024 "$work/db.tar" | cmp -s - <(head -c 1024 /dev/zero) || die "выгрузка оборвана"
    kill "$writer" 2>/dev/null || true
    wait "$writer" 2>/dev/null || true
    python3 -I - "$work/db.tar" "${rows% *}" <<'PY'
import sqlite3, sys, tarfile, tempfile, os
with tempfile.TemporaryDirectory() as d, tarfile.open(sys.argv[1]) as tar:
    for e in tar:
        for end in ("app.db", "app.db-wal"):
            if e.name == f"app/{end}":
                with open(os.path.join(d, end), "wb") as f:
                    f.write(tar.extractfile(e).read())
    db = sqlite3.connect(os.path.join(d, "app.db"))
    good = db.execute("PRAGMA integrity_check").fetchone()[0]
    name = db.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchone()[0]
    rows = db.execute(f'SELECT count(*) FROM "{name}"').fetchone()[0]
    print(f"копия на ходу: integrity_check {good}, строк {rows}, до выгрузки {sys.argv[2]}")
    sys.exit(good != "ok" or rows < int(sys.argv[2].split()[0]))
PY
    echo "ok   выгрузка на ходу: $((size / 1024)) КиБ за $t0 мс"
    rows=$(number "$(app /count | cut -d' ' -f1)") || die "/count"
    console db import --replace <"$work/db.tar" || die "db import"
    sleep 5
    alive
    [[ $(app /check) == ok ]] || die "integrity_check после загрузки"
    size=$(number "$(app /count | cut -d' ' -f1)") || die "/count"
    ((size < rows)) || die "загрузка не вернула прежние данные"
    echo "ok   загрузка: база из копии на месте"
}

dead() {
    [[ $STORE == data ]] || die "dead — только для тома /data"
    load_state
    local rows t0 file=$work/data.tar
    app /init >/dev/null || die "/init"
    for k in {500000001..500000100}; do app "/insert?k=$k" >/dev/null || die "/insert"; done
    rows=$(app /count)
    [[ $rows != 0* ]] || die "таблица пуста: $rows"
    tools/wsos backup "$ip" "$file"
    say "УМЕРЛИ СЕРВЕР И ДИСК: удаляю $server и $volume"
    hapi DELETE "/servers/$server" >/dev/null
    t0=$SECONDS
    # Диск удаляется, когда отключится от сервера.
    for _ in $(seq 30); do
        hapi DELETE "/volumes/$volume" >/dev/null 2>&1 && break
        sleep 1
    done
    create_server
    wait_server
    create_volume
    deploy
    # `wsos backup` кладёт и служебные файлы: ключи входа, секреты, правила.
    tools/wsos restore "$ip" "$file" --system --keys
    alive
    [[ $(app /check) == ok ]] || die "integrity_check после восстановления"
    [[ $(app /count) == "$rows" ]] || die "строк $(app /count), в выгрузке $rows"
    echo "ok   новый сервер, пустой диск, данные из выгрузки ($rows): $((SECONDS - t0)) с"

    say "УМЕР ТОЛЬКО СЕРВЕР: удаляю $server, диск $volume остаётся"
    app "/insert?k=424242" >/dev/null
    hapi DELETE "/servers/$server" >/dev/null
    t0=$SECONDS
    create_server
    wait_server
    action "/volumes/$volume/actions/attach" "{\"server\":$server,\"automount\":false}"
    deploy
    [[ $(app /check) == ok && $(app '/count?from=424242&to=424242') == 1 ]] || die "данные на прежнем диске"
    echo "ok   новый сервер, прежний диск: $((SECONDS - t0)) с"
}

down() {
    local id left
    for id in $(ids servers); do hapi DELETE "/servers/$id" >/dev/null && echo "удалён сервер $id"; done
    for _ in $(seq 12); do
        for id in $(ids volumes); do hapi DELETE "/volumes/$id" >/dev/null 2>&1 && echo "удалён диск $id"; done
        for id in $(ids primary_ips); do hapi DELETE "/primary_ips/$id" >/dev/null 2>&1 && echo "удалён адрес $id"; done
        left=$(ids servers)$(ids volumes)$(ids primary_ips)
        [[ -n $left ]] || return 0
        sleep 5
    done
    echo "ВНИМАНИЕ: остались ресурсы: $left — проверьте Hetzner Console" >&2
    return 1
}

case ${1:-} in
up | power | dead | down) "$1" ;;
all)
    trap down EXIT
    up
    power
    [[ $STORE == db ]] || dead
    ;;
*) sed -n '1d;/^#/!q;p' "$0"; exit 2 ;;
esac
