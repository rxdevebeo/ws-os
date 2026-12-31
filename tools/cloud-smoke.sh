#!/usr/bin/env bash
# Короткий прогон на настоящем сервере Hetzner Cloud (этап 19, блок Г, шаг 6):
# то, чего QEMU не воспроизводит — гипервизор, virtio-scsi и сеть Hetzner
# (DHCP /32, шлюз вне подсети), Volume, сброс и выключение через API.
# По событию: перед выпуском WS-OS, при изменении драйверов, сети, загрузки.
#
#   tools/wsos cloud-smoke            (= tools/cloud-smoke.sh run)
#   tools/cloud-smoke.sh run          up, сценарии, down (down — и при ошибке)
#   tools/cloud-smoke.sh price        оценка расходов, ничего не создаёт
#   tools/cloud-smoke.sh down         удалить всё с меткой wsos=smoke
#
# Сценарии (приложение — SQLite на томе, userland/js/volume.js,
# manifests/volume.toml):
#   boot      rescue, запись образа, загрузка: приложение отвечает, том
#             смонтирован, часы сверены по SNTP; 40 строк в базе; в итоге —
#             включён ли учёт steal time KVM
#   reboot    reboot с консоли: строки целы, аварийной загрузка не считается
#   reset     сброс через API (жёсткий, как сбой гипервизора): строки целы,
#             integrity_check ok, причина — в логе (boot: attempt/crashed)
#   shutdown  выключение через API (ACPI, кнопка питания): мягкая остановка
#             («power button pressed» в логе, он переживает перезагрузку), включение,
#             аварийных не прибавилось
# Итог и лог консоли — out/cloud-smoke/ВРЕМЯ/.
#
# Расходы. Перед созданием — цена сервера и диска из API Hetzner; если оценка
# за MAX_MINUTES (по умолчанию 40) с округлением до часа больше
# CLOUD_LIMIT_EUR (по умолчанию 0,10 €), прогон не начинается. Сторож удаляет
# ресурсы через MAX_MINUTES, даже если сценарий завис; down — и при ошибке,
# и по Ctrl+C. Обычный прогон — CX23 и диск 10 ГБ на час: около 0,01 €.
#   HETZNER_API_TOKEN  в окружении или в .env
#   SSH_KEY            ключ rescue, зарегистрированный в Hetzner (~/.ssh/hetzner);
#                      ключи самой WS-OS создаются на прогон
#   RESCUE_FINGERPRINT отпечаток ключа хоста rescue для сверки; без него ключ
#                      принимается при первом входе (RESCUE_TOFU=1 по умолчанию)
#   TYPES              типы сервера по очереди (cx23 cx33 cpx22), LOCATION (hel1)
#   CLOUD_REV          коммит образа (HEAD): собирается из чистой копии
#                      (git worktree в ~/.cache/wsos), не из рабочего дерева
set -euo pipefail
cd "$(dirname "$0")/.."
[[ -n ${HETZNER_API_TOKEN:-} || ! -f .env ]] || HETZNER_API_TOKEN=$(sed -n 's/^[[:space:]]*\(export[[:space:]]\+\)\?HETZNER_API_TOKEN=["'\'']\?\([A-Za-z0-9]*\)["'\'']\?[[:space:]]*$/\2/p' .env | tail -n 1)
[[ -n ${HETZNER_API_TOKEN:-} ]] || { echo "нет HETZNER_API_TOKEN" >&2; exit 1; }
export HETZNER_API_TOKEN
export SSH_KEY=${SSH_KEY:-$HOME/.ssh/hetzner}
# Ключ rescue одноразового сервера прогона принимается при первом входе
# (RESCUE_TOFU, tools/hetzner.sh): сервер живёт минуты, секретов
# развёртывания на нём нет — ключи WS-OS создаются на прогон. Сверка —
# RESCUE_FINGERPRINT=SHA256:… из веб-консоли сервера, тогда TOFU не нужен.
[[ -n ${RESCUE_FINGERPRINT:-} ]] || export RESCUE_TOFU=${RESCUE_TOFU:-1}
LOCATION=${LOCATION:-hel1}
TYPES=${TYPES:-"cx23 cx33 cpx22"}
CLOUD_LIMIT_EUR=${CLOUD_LIMIT_EUR:-0.10}
MAX_MINUTES=${MAX_MINUTES:-40}
VOLUME_GB=10
# Значения идут в JSON запроса к API без экранирования (проход 3, L4).
[[ $LOCATION =~ ^[a-z0-9-]+$ ]] || { echo "LOCATION: Hetzner location name" >&2; exit 2; }
for t in $TYPES; do [[ $t =~ ^[a-z0-9-]+$ ]] || { echo "TYPES: Hetzner server type names" >&2; exit 2; }; done
label=wsos%3Dsmoke
work=$PWD/out/cloud-smoke/$(date -u +%Y%m%d-%H%M)
server= volume= ip= guard= src=

source tools/env.sh
hapi() {
    curl --silent --show-error --fail-with-body -X "$1" -H @<(printf 'Authorization: Bearer %s\n' "$HETZNER_API_TOKEN") \
        -H "Content-Type: application/json" ${3:+--data "$3"} "https://api.hetzner.cloud/v1$2"
}
field() { python3 -I -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
ids() { hapi GET "/$1?label_selector=$label&per_page=50" | field "' '.join(str(x['id']) for x in d['$1'])"; }
say() { echo "[$(date +%T)] $*" | tee -a "$work/summary"; }
die() { say "FAIL cloud-smoke: $*"; exit 1; }
action() { # action ПУТЬ [JSON] — запустить и дождаться
    local id status
    id=$(hapi POST "$1" "${2:-{\}}" | field "d['action']['id']")
    for _ in $(seq 180); do
        status=$(hapi GET "/actions/$id" | field "d['action']['status']")
        [[ $status != success ]] || return 0
        [[ $status != error ]] || die "$1: ошибка действия $id"
        sleep 1
    done
    die "$1: действие $id не закончилось"
}

# Оценка: часы сервера и диска с округлением вверх (Hetzner считает по часам).
# Печатает «ТИП ЦЕНА_ЧАСА ОЦЕНКА» для первого типа, что есть в LOCATION.
estimate() {
    local types pricing
    types=$(hapi GET "/server_types?per_page=50")
    pricing=$(hapi GET /pricing)
    python3 -I - "$TYPES" "$LOCATION" "$MAX_MINUTES" "$VOLUME_GB" "$types" "$pricing" <<'EOF'
import json, math, sys
want, loc, minutes, gb = sys.argv[1].split(), sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
types = {t["name"]: t for t in json.loads(sys.argv[5])["server_types"]}
pricing = json.loads(sys.argv[6])["pricing"]
hours = math.ceil(minutes / 60)
vol_month = float(pricing["volume"]["price_per_gb_month"]["gross"]) * gb
for name in want:
    t = types.get(name)
    if not t:
        continue
    price = next((p for p in t["prices"] if p["location"] == loc), None)
    if not price:
        continue
    hourly = float(price["price_hourly"]["gross"])
    # Диск: месячная цена, поделённая на 730 часов, тоже по часам вверх.
    total = hours * (hourly + vol_month / 730)
    print(name, f"{hourly:.4f}", f"{total:.4f}")
EOF
}

price() {
    mkdir -p "$work"
    local lines
    lines=$(estimate)
    [[ -n $lines ]] || die "ни одного из типов $TYPES в $LOCATION"
    while read -r t hourly total; do
        say "$t в $LOCATION: $hourly € в час; прогон до $MAX_MINUTES мин с диском ${VOLUME_GB} ГБ — до $total € (предел $CLOUD_LIMIT_EUR €)"
    done <<<"$lines"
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
    echo "ВНИМАНИЕ: остались ресурсы wsos=smoke: $left — проверьте Hetzner Console" >&2
    return 1
}

export WSOS_SSH_DIR=$work/ssh WSOS_SECRETS_DIR=$work/secrets
export WSOS_SSH_KEY=$work/ssh/client WSOS_KNOWN_HOSTS=$work/ssh/known_hosts
keys() {
    # Закрытые ключи и ключ журнала — только владельцу (проход 3, L4).
    local old_umask
    old_umask=$(umask)
    umask 077
    mkdir -p "$WSOS_SSH_DIR" "$WSOS_SECRETS_DIR/audit"
    ssh-keygen -q -t ed25519 -N '' -f "$WSOS_SSH_DIR/host_ed25519"
    ssh-keygen -q -t ed25519 -N '' -f "$WSOS_SSH_DIR/client"
    cp "$WSOS_SSH_DIR/client.pub" "$WSOS_SSH_DIR/authorized_keys"
    echo "* $(cut -d' ' -f1,2 "$WSOS_SSH_DIR/host_ed25519.pub")" >"$WSOS_SSH_DIR/known_hosts"
    python3 -I -c 'import secrets; print(secrets.token_hex(32))' >"$WSOS_SECRETS_DIR/audit/key"
    umask "$old_umask"
}
console() {
    timeout 120 ssh -F /dev/null -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$WSOS_KNOWN_HOSTS" \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=10 -i "$WSOS_SSH_KEY" "wsos@$ip" "$@" </dev/null
}
app() { curl --silent --show-error --fail-with-body --max-time 60 "http://$ip:3000$1"; }
alive() { # alive — до ответа приложения; секунды — в $s
    local t0=$SECONDS
    while ((SECONDS - t0 < 400)); do
        curl --silent --fail --max-time 2 "http://$ip:3000/volume" >/dev/null 2>&1 && { s=$((SECONDS - t0)); return 0; }
        sleep 1
    done
    die "приложение не отвечает 400 с"
}
metric() { console metrics | metric_of "$1"; }
rows() { # rows — строки 1..40 на месте и база цела
    local got check
    got=$(number "$(app "/count?from=1&to=40")") || die "$1: /count"
    ((got == 40)) || die "$1: строк 1..40 на месте $got"
    check=$(app /check)
    [[ $check == ok ]] || die "$1: integrity_check: $check"
}

up() {
    # Стенды, забытые прежними прогонами: платные.
    HETZNER_API_TOKEN=$HETZNER_API_TOKEN python3 -I tools/hetzner-sweep.py delete --hours "${HETZNER_SWEEP_HOURS:-6}" ||
        echo "ВНИМАНИЕ: уборка забытых стендов не удалась" >&2
    keys
    [[ -z $(ids servers)$(ids volumes) ]] || die "ресурсы wsos=smoke уже есть: tools/cloud-smoke.sh down"
    local fp key t out
    fp=$(ssh-keygen -E md5 -lf "$SSH_KEY" | cut -d' ' -f2 | sed 's/^MD5://')
    key=$(hapi GET /ssh_keys | python3 -I -c "import json,sys; print(next(k['id'] for k in json.load(sys.stdin)['ssh_keys'] if k['fingerprint'] == sys.argv[1]))" "$fp")
    for t in $1; do
        if out=$(hapi POST /servers "{\"name\":\"wsos-smoke\",\"server_type\":\"$t\",\"location\":\"$LOCATION\",\"image\":\"ubuntu-24.04\",\"ssh_keys\":[$key],\"labels\":{\"wsos\":\"smoke\"}}" 2>&1); then
            server=$(field "d['server']['id']" <<<"$out")
            ip=$(field "d['server']['public_net']['ipv4']['ip']" <<<"$out")
            say "сервер $server ($t, $LOCATION, $ip)"
            break
        fi
        echo "$t — $(sed -n 's/.*"message": *"\([^"]*\)".*/\1/p' <<<"$out" | head -1)" >&2
    done
    [[ -n $server ]] || die "сервер не создан"
    for _ in $(seq 120); do
        [[ $(hapi GET "/servers/$server" | field "d['server']['status'] + str(d['server']['locked'])") != runningFalse ]] || break
        sleep 1
    done
    out=$(hapi POST /volumes "{\"name\":\"wsos-smoke-$(date +%s)\",\"size\":$VOLUME_GB,\"server\":$server,\"automount\":false,\"labels\":{\"wsos\":\"smoke\"}}")
    volume=$(field "d['volume']['id']" <<<"$out")
    say "диск $volume (${VOLUME_GB} ГБ)"
    sleep 10
    tools/hetzner.sh rescue "$ip" >>"$work/deploy.log" 2>&1 || die "rescue (лог — $work/deploy.log)"
    say "rescue готова"
    # Образ — из чистой копии коммита: незакоммиченные правки рабочего дерева
    # в прогон не попадают.
    # Свой каталог сборки: build-скрипты, собранные в копии, помнят её путь,
    # а копия удаляется — в общем каталоге они сломали бы сборку из репозитория.
    echo "$ip" | (cd "$src" && WSOS_TARGET_DIR=${XDG_CACHE_HOME:-$HOME/.cache}/wsos/target-cloud-smoke BUN=1 APP=volume.js MANIFEST=manifests/volume.toml tools/hetzner.sh deploy "$ip" server bios) \
        >>"$work/deploy.log" 2>&1 || die "запись образа (лог — $work/deploy.log)"
    say "образ записан"
}

scenarios() {
    local s crashes after
    alive
    app /init >/dev/null || die "/init"
    for k in $(seq 1 40); do app "/insert?k=$k" >/dev/null || die "вставка $k"; done
    rows boot
    (($(metric vol_blocks) > 0)) || die "boot: том не смонтирован (vol_blocks=0)"
    sleep 20
    console time >"$work/time.txt" || true
    say "ok   boot: приложение через $s с после записи, том на Volume (virtio-scsi), 40 строк; часы: $(grep -m1 -i 'offset\|sync' "$work/time.txt" | tr -s ' ' | cut -c1-80)"
    # Учёт времени, отнятого гипервизором (kernel/src/steal.rs): есть ли
    # KVM_FEATURE_STEAL_TIME у Hetzner. Отчёт, не провал: без признака ядро
    # оценивает паузы по длине захода в программу.
    console log 2000 >"$work/log-boot.txt" || true
    say "     steal time: $(grep -m1 -o 'KVM steal time enabled\|no KVM steal time ([^)]*)' "$work/log-boot.txt" || echo 'строки нет в логе'), user_cpu_stolen_us=$(metric user_cpu_stolen_us)"

    crashes=$(metric boot_crashes_hour)
    console reboot >/dev/null || true
    sleep 15
    alive
    rows reboot
    after=$(metric boot_crashes_hour)
    ((after <= crashes)) || die "reboot: сочтена аварийной ($crashes → $after)"
    say "ok   reboot с консоли: снова отвечает через $s с, строки целы, аварийных $crashes → $after"

    crashes=$after
    action "/servers/$server/actions/reset"
    alive
    rows reset
    console log 400 >"$work/log-reset.txt" || true
    grep -q "boot: .*\(crashed boots\|attempt \|recovery mode\)" "$work/log-reset.txt" ||
        die "reset: причина не видна в логе ($work/log-reset.txt)"
    say "ok   reset через API: снова через $s с, integrity_check ok, в логе: $(grep -m1 -o 'boot: .*\(crashed boots\|attempt \).*' "$work/log-reset.txt" | cut -c1-90)"

    crashes=$(metric boot_crashes_hour)
    action "/servers/$server/actions/shutdown"
    for _ in $(seq 120); do
        [[ $(hapi GET "/servers/$server" | field "d['server']['status']") != off ]] || break
        sleep 2
    done
    [[ $(hapi GET "/servers/$server" | field "d['server']['status']") == off ]] || die "shutdown: сервер не выключился за 4 минуты (ACPI)"
    action "/servers/$server/actions/poweron"
    alive
    rows shutdown
    console log 600 >"$work/log-shutdown.txt" || true
    # «clean stop done» пишется после последней фиксации лога на томе — после
    # включения видна строка кнопки питания.
    grep -q "power button pressed\|clean stop done" "$work/log-shutdown.txt" ||
        die "shutdown: в логе нет мягкой остановки (power button pressed)"
    after=$(metric boot_crashes_hour)
    ((after <= crashes)) || die "shutdown: сочтено аварийной ($crashes → $after)"
    say "ok   shutdown через API (ACPI): мягкая остановка, включение — ответ через $s с, аварийных $crashes → $after"
    console metrics | grep -E "^(vol_errors|blk_resets|virtio_net_resets|time_offset_ms) " | tr '\n' ' ' | sed 's/^/     /' | tee -a "$work/summary"
    echo | tee -a "$work/summary"
    [[ $(metric vol_errors) == 0 ]] || die "ошибки тома: vol_errors=$(metric vol_errors)"
}

run() {
    mkdir -p "$work"
    local line t total
    line=$(estimate | head -1)
    [[ -n $line ]] || die "ни одного из типов $TYPES в $LOCATION"
    read -r t _ total <<<"$line"
    python3 -I -c "import sys; sys.exit(0 if float(sys.argv[1]) <= float(sys.argv[2]) else 1)" "$total" "$CLOUD_LIMIT_EUR" ||
        die "оценка $total € ($t, $MAX_MINUTES мин) больше предела CLOUD_LIMIT_EUR=$CLOUD_LIMIT_EUR €"
    say "оценка: $t, до $MAX_MINUTES мин — до $total € (предел $CLOUD_LIMIT_EUR €)"
    # Сторож: через MAX_MINUTES — удалить ресурсы и завершить прогон.
    # Чистая копия CLOUD_REV (по умолчанию HEAD) вне общей папки.
    src=${XDG_CACHE_HOME:-$HOME/.cache}/wsos/cloud-smoke-src
    git worktree remove --force "$src" 2>/dev/null || rm -rf "$src"
    git worktree prune
    # Копия — на диске пользователя, а .git — на общей папке другого владельца.
    export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0="$src"
    git worktree add -q --detach "$src" "${CLOUD_REV:-HEAD}" || die "git worktree $src"
    # Права исполнения в индексе не везде записаны (общая папка без них).
    chmod +x "$src"/tools/*.sh "$src"/tools/*.py "$src"/tools/wsos
    say "образ из $(git -C "$src" log -1 --format='%h %s' | cut -c1-70)"
    local me=$$
    (
        sleep $((MAX_MINUTES * 60))
        echo "[$(date +%T)] cloud-smoke: $MAX_MINUTES мин истекли — удаляю ресурсы" | tee -a "$work/summary" >&2
        down
        kill -TERM "$me" 2>/dev/null
    ) &
    guard=$!
    trap 'pkill -P $guard 2>/dev/null || true; kill $guard 2>/dev/null || true; down; git worktree remove --force "$src" 2>/dev/null || true' EXIT
    trap 'exit 130' INT TERM
    local t0=$SECONDS
    up "$t"
    scenarios
    say "ok   cloud-smoke: все сценарии за $(((SECONDS - t0) / 60)) мин; итог — $work/summary"
}

case ${1:-run} in
run) run ;;
price) price ;;
down) down ;;
*) sed -n '1d;/^#/!q;p' "$0"; exit 2 ;;
esac
