#!/usr/bin/env bash
# Задержка fsync рядом с массовой записью соседа на настоящем диске: сценарии
# tools/test-quota.sh (manifests/quota.toml) на сервере Hetzner Cloud с
# Hetzner Volume (сетевой диск) под томом данных.
#
#   tools/hetzner-quota.sh all   up, run и down (down — и при ошибке)
#   tools/hetzner-quota.sh up    сервер, пустой диск 10 ГБ и образ
#   tools/hetzner-quota.sh run   замеры, таблица: ROUNDS раз (3) по фазам bulk,
#                                map и sync: база одна и рядом с соседом
#   STAND=ИМЯ tools/hetzner-quota.sh image   записать образ на сервер чужого стенда
#                                с пустыми дисками; затем STAND=ИМЯ … run
#   tools/hetzner-quota.sh down  удалить всё, что создал сценарий
#
# Ресурсы помечены wsos=quota; сценарий трогает только их. Платно: CX23 и диск
# 10 ГБ — около 0,02 € за прогон. `down` обязателен. Переменные — как у
# tools/hetzner-recovery.sh (HETZNER_API_TOKEN, SSH_KEY, LOCATION, TYPES).
set -euo pipefail
cd "$(dirname "$0")/.."
stand=quota app_js=quota-db.js app_manifest=manifests/quota.toml app_probe=/rows
# Чужой стенд — только для образа и замера: up и down удаляют его ресурсы.
if [[ -n ${STAND:-} ]]; then
    [[ ${1:-} == image || ${1:-} == run ]] || { echo "STAND: только image и run" >&2; exit 2; }
    stand=$STAND
fi
source tools/hetzner-stand.sh
ROUNDS=${ROUNDS:-3}

run() {
    ip=$(address) || die "нет стенда: сначала up"
    local round what alone both held rest
    console volume status
    for ((round = 1; round <= ROUNDS; round++)); do
        for what in bulk map sync; do
            app "/set?who=hog&do=idle" >/dev/null
            sleep 3
            alone=$(app "/lat?s=20&gap=10" 120) || die "одна: $alone"
            held=$(metric vol_writes_held)
            app "/set?who=hog&do=$what" >/dev/null
            sleep 3
            both=$(app "/lat?s=25&gap=10" 120) || die "рядом: $both"
            held=$(($(metric vol_writes_held) - held))
            app "/set?who=hog&do=idle" >/dev/null
            sleep 4
            rest=$(console log 40 | grep -o "quota-hog: [a-z]* \(wrote\|made\).*" | tail -1)
            awk -v r="$round" -v w="$what" -v a="$alone" -v b="$both" -v h="$held" -v s="$rest" 'BEGIN {
                split(a, x, " "); split(b, y, " ")
                printf "%d %-5s одна — %s; рядом — %s (число p50 p99 max, мс); p99 ×%.1f; придержано %d; %s\n", r, w, a, b, y[3] / x[3], h, s }'
        done
    done
    [[ $(app /check 120) == ok ]] || die "integrity_check"
    console metrics | grep -E "^(vol_commits|vol_commit_us_max|vol_errors|vol_flushes|vol_writes) "
}

case ${1:-} in
up | run | down) "$1" ;;
image)
    ip=$(address) || die "нет стенда: сначала up"
    write_image
    ;;
all)
    trap down EXIT
    up
    run
    ;;
*) sed -n '1d;/^#/!q;p' "$0"; exit 2 ;;
esac
