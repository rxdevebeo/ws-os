# Стенд из одного сервера Hetzner Cloud с Hetzner Volume под томом данных;
# подключают tools/hetzner-quota.sh, tools/hetzner-volume.sh и
# tools/hetzner-kernel.sh. До подключения:
#   stand=ИМЯ       метка wsos=ИМЯ и имена ресурсов; стенд трогает только их
#   app_js=ФАЙЛ, app_manifest=ФАЙЛ, app_probe=ПУТЬ   что развернуть и каким
#                   запросом узнать, что приложение отвечает
#   prepare_server()  функция, если есть, получает номер созданного сервера до
#                   записи образа (частная сеть)
#   disks=N         дисков Hetzner Volume (по умолчанию 1: том данных)
#   disk_gb=N       размер каждого, ГБ (10)
#   image=0         образ не записывать: стенд запишет его позже сам
# Переменные — как у tools/hetzner-recovery.sh (HETZNER_API_TOKEN, SSH_KEY,
# LOCATION, TYPES).
source tools/env.sh
[[ -n ${HETZNER_API_TOKEN:-} || ! -f .env ]] || HETZNER_API_TOKEN=$(sed -n 's/^[[:space:]]*\(export[[:space:]]\+\)\?HETZNER_API_TOKEN=["'\'']\?\([A-Za-z0-9]*\)["'\'']\?[[:space:]]*$/\2/p' .env | tail -n 1)
[[ -n ${HETZNER_API_TOKEN:-} ]] || { echo "нет HETZNER_API_TOKEN" >&2; exit 1; }
export HETZNER_API_TOKEN
export SSH_KEY=${SSH_KEY:-$HOME/.ssh/hetzner}
LOCATION=${LOCATION:-hel1}
TYPES=${TYPES:-"cx23 cx33 cpx22"}
label=wsos%3D$stand
work=$PWD/out/hetzner-$stand
mkdir -p "$work/ssh" "$work/secrets"
hapi() {
    curl --silent --show-error --fail-with-body -X "$1" -H @<(printf 'Authorization: Bearer %s\n' "$HETZNER_API_TOKEN") \
        -H "Content-Type: application/json" ${3:+--data "$3"} "https://api.hetzner.cloud/v1$2"
}
field() { python3 -I -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
ids() { hapi GET "/$1?label_selector=$label&per_page=50" | field "' '.join(str(x['id']) for x in d['$1'])"; }
say() { echo "[$(date +%T)] $*"; }
die() { echo "FAIL hetzner-$stand: $*" >&2; exit 1; }
[[ $LOCATION =~ ^[a-z0-9-]+$ ]] || die "LOCATION: имя площадки Hetzner"
for t in $TYPES; do [[ $t =~ ^[a-z0-9-]+$ ]] || die "TYPES: имена типов серверов"; done
address() { hapi GET "/servers?label_selector=$label" | field "d['servers'][0]['public_net']['ipv4']['ip']"; }
export WSOS_SSH_DIR=$work/ssh WSOS_SECRETS_DIR=$work/secrets
console() {
    timeout 120 ssh -F /dev/null -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$work/ssh/known_hosts" \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=10 -i "$work/ssh/client" "wsos@$ip" "$@" </dev/null
}
app() { curl --silent --show-error --fail-with-body --max-time "${2:-60}" "http://$ip:3000$1"; }
metric() { console metrics | metric_of "$1"; }

up() {
    # Стенды, забытые прежними прогонами: платные.
    HETZNER_API_TOKEN=$HETZNER_API_TOKEN python3 -I tools/hetzner-sweep.py delete --hours "${HETZNER_SWEEP_HOURS:-6}" ||
        echo "ВНИМАНИЕ: уборка забытых стендов не удалась" >&2
    [[ -z $(ids servers)$(ids volumes) ]] || die "стенд уже есть: сначала down"
    # Ключи — только на этот стенд: образ с ними не секретен.
    [[ -f $work/ssh/client ]] || {
        ssh-keygen -q -t ed25519 -N '' -f "$work/ssh/host_ed25519"
        ssh-keygen -q -t ed25519 -N '' -f "$work/ssh/client"
        cp "$work/ssh/client.pub" "$work/ssh/authorized_keys"
    }
    echo "* $(cut -d' ' -f1,2 "$work/ssh/host_ed25519.pub")" >"$work/ssh/known_hosts"
    local fp key t out server=
    fp=$(ssh-keygen -E md5 -lf "$SSH_KEY" | cut -d' ' -f2 | sed 's/^MD5://')
    key=$(hapi GET /ssh_keys | python3 -I -c "import json,sys; print(next(k['id'] for k in json.load(sys.stdin)['ssh_keys'] if k['fingerprint'] == sys.argv[1]))" "$fp")
    for t in $TYPES; do
        if out=$(hapi POST /servers "{\"name\":\"wsos-$stand\",\"server_type\":\"$t\",\"location\":\"$LOCATION\",\"image\":\"ubuntu-24.04\",\"ssh_keys\":[$key],\"labels\":{\"wsos\":\"$stand\"}}" 2>&1); then
            server=$(field "d['server']['id']" <<<"$out")
            say "сервер $server ($t, $LOCATION)"
            break
        fi
        echo "$t — $(sed -n 's/.*"message": *"\([^"]*\)".*/\1/p' <<<"$out" | head -1)" >&2
    done
    [[ -n $server ]] || die "сервер не создан"
    for _ in $(seq 120); do
        [[ $(hapi GET "/servers/$server" | field "d['server']['status'] + str(d['server']['locked'])") != runningFalse ]] || break
        sleep 1
    done
    if declare -F prepare_server >/dev/null; then prepare_server "$server"; fi
    for ((t = 1; t <= ${disks:-1}; t++)); do
        # Следующий диск подключается, когда сервер закончил с прежним.
        for _ in $(seq 60); do
            hapi POST /volumes "{\"name\":\"wsos-$stand-$(date +%s)-$t\",\"size\":${disk_gb:-10},\"server\":$server,\"automount\":false,\"labels\":{\"wsos\":\"$stand\"}}" >/dev/null 2>&1 && break
            sleep 2
        done
    done
    [[ $(ids volumes | wc -w) == "${disks:-1}" ]] || die "диски не созданы"
    ip=$(address)
    [[ ${image:-1} == 0 ]] || write_image
}
firmware() { # firmware АДРЕС: bios или uefi, сервер — в rescue
    # Вывод — целиком: у grep -q в канале probe обрывается, и UEFI сошла бы за BIOS.
    local out
    out=$(tools/hetzner.sh probe "$1") || return 1
    case $out in
    *"== прошивка: UEFI"*) echo uefi ;;
    *"== прошивка: "*) echo bios ;;
    *) return 1 ;;
    esac
}
# Образ — на сервер $ip через rescue-систему; ждёт ответа приложения.
write_image() {
    local out
    tools/hetzner.sh rescue "$ip" | sed 's/^/    /'
    out=$(tools/hetzner.sh probe "$ip")
    sed 's/^/    /' <<<"$out"
    # У CCX и CPX42 прошивка UEFI, у CX23 — BIOS.
    local fw=bios
    ! grep -q '^== прошивка: UEFI' <<<"$out" || fw=uefi
    echo "$ip" | RESCUE_TOFU=1 BUN=1 APP=$app_js MANIFEST=$app_manifest tools/hetzner.sh deploy "$ip" server "$fw" | sed 's/^/    /'
    alive
}
alive() {
    for _ in $(seq 300); do
        app "$app_probe" 3 >/dev/null 2>&1 && { say "приложение отвечает"; return 0; }
        sleep 1
    done
    die "приложение не отвечает"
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
# attach_net СЕРВЕР СЕТЬ АДРЕС: запрос принимают сразу, а подключение бывает
# неудачным позже (сеть ещё не видна), поэтому ждать надо итога действия.
attach_net() {
    local out id state
    for _ in $(seq 60); do
        if out=$(hapi POST "/servers/$1/actions/attach_to_network" "{\"network\":$2,\"ip\":\"$3\"}" 2>/dev/null); then
            id=$(field "d['action']['id']" <<<"$out") state=running
            for _ in $(seq 60); do
                state=$(hapi GET "/actions/$id" 2>/dev/null | field "d['action']['status']" 2>/dev/null) || state=running
                [[ $state == running ]] || break
                sleep 1
            done
            [[ $state != success ]] || return 0
        fi
        sleep 2
    done
    die "сервер $1 не подключён к сети"
}
