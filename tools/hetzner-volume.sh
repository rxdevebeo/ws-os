#!/usr/bin/env bash
# Очистка свободных блоков и рост тома на настоящем диске: manifests/volume.toml
# на сервере Hetzner Cloud с Hetzner Volume (virtio-scsi, сетевой диск).
#
#   tools/hetzner-volume.sh all    up, run и down (down — и при ошибке)
#   tools/hetzner-volume.sh up     сервер, пустой диск 10 ГБ и образ
#   tools/hetzner-volume.sh run    `volume trim` под вставками SQLite, снимок,
#                                  сброс через API посреди очистки; диск
#                                  увеличен через API до 20 ГБ под вставками,
#                                  `volume grow`; в конце диск читается из
#                                  rescue: сколько на нём осталось данных
#   tools/hetzner-volume.sh down   удалить всё, что создал сценарий
#
# Ресурсы помечены wsos=volume; сценарий трогает только их. Платно: CX23 и диск
# — около 0,02 € за прогон. `down` обязателен. Переменные — как у
# tools/hetzner-recovery.sh (HETZNER_API_TOKEN, SSH_KEY, LOCATION, TYPES).
set -euo pipefail
cd "$(dirname "$0")/.."
export PROFILE=${PROFILE:-release}
stand=volume app_js=volume.js app_manifest=manifests/volume.toml app_probe=/volume
source tools/hetzner-stand.sh
# Ключ rescue-системы закрепляет tools/hetzner.sh rescue.
rescue_known=${XDG_CACHE_HOME:-$HOME/.cache}/wsos/rescue_known_hosts
MB=${MB:-400} # размер удаляемого файла
mib=256       # блоков в МиБ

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
used() { # used СРАВНЕНИЕ МиБ — ждать, пока занятое место станет таким
    local v
    for _ in $(seq 180); do
        v=$(metric vol_used_blocks || true)
        [[ -n $v ]] && (($v $1 $2 * mib)) && return 0
        sleep 1
    done
    die "занято $v блоков, ждали $1 $2 МиБ"
}
fill() { # fill ИМЯ МиБ
    # Запрос дольше срока входной точки — файл всё равно дописывается.
    local was
    was=$(($(metric vol_used_blocks) / mib))
    app "/fill?name=$1&mb=$2" 180 >/dev/null 2>&1 || true
    used '>=' $((was + $2))
}
acked() { console log 400 | grep -o "burst acked [0-9]*" | tail -1 | cut -d' ' -f3; }
writing() { # вставки идут: номер подтверждённой растёт
    local was now
    was=$(acked)
    for _ in $(seq 30); do
        now=$(acked)
        [[ -n $now && $now != "$was" ]] && return 0
        sleep 1
    done
    die "вставки стоят на ${was:-нуле}"
}
checked() { # checked ОТ ДО
    local out n
    out=$(app /check 120) || die "/check: $out"
    [[ $out == ok ]] || die "integrity_check: $out"
    n=$(number "$(app "/count?from=$1&to=$2")") || die "/count"
    ((n == $2 - $1 + 1)) || die "строк $1..$2: $n"
}
clean() {
    [[ $(metric vol_errors) == 0 && $(metric vol_trim_errors) == 0 ]] ||
        die "ошибки диска: $(metric vol_errors), очистки: $(metric vol_trim_errors)"
}

run() {
    local server volume out t last
    ip=$(address) || die "нет стенда: сначала up"
    server=$(ids servers) volume=$(ids volumes)
    console volume status
    app /init >/dev/null || die "/init"
    say "вставка одной строки без нагрузки: $(app '/bench?n=300' 120) мс"
    fill big "$MB"
    say "файл $MB МиБ: фиксация до $(($(metric vol_commit_us_max) / 1000)) мс, оборот исполнителя до $(($(metric loop_us_max) / 1000)) мс"
    app "/rm?name=big" >/dev/null
    used '<' 50
    app "/burst?from=2000000" >/dev/null
    writing
    t=$(date +%s%N)
    out=$(console volume trim) || die "volume trim: $out"
    t=$((($(date +%s%N) - t) / 1000000))
    say "volume trim под вставками: $out, $t мс"
    writing
    clean
    say "второй раз: $(console volume trim)"
    last=$(acked)

    # Снимок держит свои блоки: файл из него читается целиком.
    fill kept 60
    console volume snapshot keep >/dev/null || die "volume snapshot"
    app "/rm?name=kept" >/dev/null
    sleep 6
    console volume trim >/dev/null || die "volume trim со снимком"
    t=$(date +%s%N)
    console volume get .apps/app/kept keep >"$work/kept" ||
        die "volume get: $(stat -c %s "$work/kept") байт, $(head -c 200 "$work/kept" | tr -cd "[:print:]")"
    [[ $(stat -c %s "$work/kept") == $((60 << 20)) ]] || die "файл снимка: $(stat -c %s "$work/kept") байт"
    rm -f "$work/kept"
    say "volume get 60 МиБ: $((($(date +%s%N) - t) / 1000000)) мс"
    console volume drop keep >/dev/null || die "volume drop"
    say "файл снимка после очистки цел"

    # Сброс машины посреди очистки.
    console volume trim >/dev/null 2>&1 &
    t=$!
    action "/servers/$server/actions/reset"
    wait "$t" || true
    alive
    console boot clear >/dev/null || die "boot clear"
    checked 2000000 "$last"
    say "сброс посреди очистки: строки 2000000..$last на месте, integrity_check ok"

    # Рост диска под вставками.
    app "/burst?from=3000000" >/dev/null
    writing
    action "/volumes/$volume/actions/resize" '{"size":20}'
    say "диск увеличен до 20 ГБ"
    writing
    clean
    out=$(console volume grow) || die "volume grow: $out"
    [[ $out == "volume grown from 10240 to 20480 MiB" ]] || die "volume grow: $out"
    writing
    say "$out"
    last=$(acked)
    action "/servers/$server/actions/reset"
    alive
    console boot clear >/dev/null || die "boot clear"
    [[ $(metric vol_blocks) == $((20480 * mib)) ]] || die "после сброса: $(metric vol_blocks) блоков"
    checked 3000000 "$last"
    say "сброс после роста: 20 ГБ, строки 3000000..$last на месте"
    out=$(console volume trim) || die "volume trim после роста: $out"
    say "volume trim после роста: $out"
    used '>=' 0
    t=$(($(metric vol_used_blocks) / mib))
    clean

    # Что осталось на диске, видно только снаружи.
    tools/hetzner.sh rescue "$ip" | sed 's/^/    /'
    out=$(ssh -F /dev/null -o ServerAliveInterval=15 -o StrictHostKeyChecking=yes -o HostKeyAlgorithms=ssh-ed25519 -o UserKnownHostsFile="$rescue_known" -o LogLevel=ERROR \
        -o IdentitiesOnly=yes -i "$SSH_KEY" "root@$ip" python3 -I - <<'P'
import os
disk = os.path.realpath(next("/dev/disk/by-id/" + n for n in os.listdir("/dev/disk/by-id") if n.startswith("scsi-0HC_Volume_")))
left = 0
zero = bytes(1 << 20)
with open(disk, "rb", buffering=0) as f:
    while chunk := f.read(1 << 20):
        left += chunk != zero[: len(chunk)]
print(left)
P
    )
    out=$(number "$out") || die "ответ rescue-системы"
    say "занято томом $t МиБ, участков диска по 1 МиБ с данными: $out"
    ((out < t + MB / 2)) || die "диск не освободил место"
    echo "ok   hetzner-volume"
}

case ${1:-} in
up | run | down) "$1" ;;
all)
    trap down EXIT
    up
    run
    ;;
*) sed -n '1d;/^#/!q;p' "$0"; exit 2 ;;
esac
