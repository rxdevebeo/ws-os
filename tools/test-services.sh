#!/usr/bin/env bash
# Службы: `after` и `health` в QEMU (manifests/services.toml,
# userland/js/services.js):
#   - db начинает слушать через 6 с; задание migrate и app с after = ["db"]
#     ждут его, в ps — «waiting for db», потом стартуют по порядку;
#   - /healthz отвечает 500 — экземпляр не получает запросов, но не
#     перезапускается и сам возвращается;
#   - /healthz не отвечает — три раза подряд по 2 с, мягкий перезапуск;
#   - здоровый экземпляр не перезапускается;
#   - /tmp: при tmp_mib = 8 запись упирается в свою квоту (ENOSPC), ps
#     показывает счёт; после падения файлы программы удалены, квота снова
#     свободна (FAILURES П10).
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip services: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
source tools/env.sh
export HOST_PORT=${HOST_PORT:-18580}
source tools/qemu-server.sh

work=out/test-services
keys=$work/ssh
rm -rf "$work"
mkdir -p "$keys"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
export ROOTFS=$rootfs MANIFEST=manifests/services.toml MEMORY=2G CPU=max TIMEOUT=300 APP_PORT=3000
trap 'rm -rf "$keys"; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
app=http://127.0.0.1:$((HOST_PORT + 2))
console() {
    timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
wait_log() {
    for ((i = 0; i < $2; i++)); do
        grep -aq "$1" "$log" && return 0
        sleep 1
    done
    return 1
}
line() { grep -an "$1" "$log" | head -1 | cut -d: -f1; }
value() { console metrics | awk -v n="$1" '$1 == n { print $2 }'; }
pid() { curl -sf --max-time 5 "$app/pid" | awk '{ print $2 }'; }

start_server services
wait_log 'app: waiting for db (after)' 60 || fail "app не ждёт db"
grep -q 'waiting for db (after)' <<<"$(console ps)" || fail "ps: $(console ps)"
wait_log 'app listening on 3000' 120 || fail "app не запустился"
db=$(line 'db listening on 3100')
ran=$(line 'migrate ran')
up=$(line 'app listening on 3000')
[[ -n $db && -n $ran && $db -lt $ran && $ran -lt $up ]] || fail "порядок: db $db, migrate $ran, app $up"
echo "ok   after: migrate и app ждали db ($(grep -ao 'app: db ready after [0-9]* ms' "$log"))"

first=$(pid)
[[ -n $first ]] || fail "app не отвечает"
sleep 35
[[ $(pid) == "$first" && $(value user_health_restarts) == 0 ]] || fail "здоровый экземпляр перезапущен"
curl -sf --max-time 5 "$app/sick?ms=30000" >/dev/null
wait_log 'health /healthz: HTTP 500: not ready' 60 || fail "500 не вывел экземпляр из выбора"
[[ $(curl -s -o /dev/null --max-time 5 -w '%{http_code}' "$app/pid") == 503 ]] || fail "не готовый экземпляр получает запросы"
for ((i = 0; i < 60; i++)); do
    second=$(pid) && [[ -n $second ]] && break
    sleep 1
done
[[ ${second:-} == "$first" ]] || fail "после 500 процесс сменился или не вернулся: ${second:-нет ответа}"
[[ $(value user_health_restarts) == 0 ]] || fail "user_health_restarts $(value user_health_restarts)"
echo "ok   health: 500 — без запросов и без перезапуска, потом тот же процесс снова в выборе"

curl -sf --max-time 5 "$app/mute" >/dev/null
wait_log 'failed 3 times in a row (no answer in 2000 ms)' 60 || fail "молчание не привело к перезапуску"
for ((i = 0; i < 60; i++)); do
    third=$(pid) && [[ -n $third && $third != "$second" ]] && break
    sleep 1
done
[[ -n ${third:-} && $third != "$second" ]] || fail "после молчания новый процесс не отвечает"
echo "ok   health: нет ответа за 2 с — перезапуск"
out=$(curl -sf --max-time 30 "$app/fill?mb=20")
read -r wrote code <<<"$out"
[[ $code == ENOSPC && $wrote -ge 6 && $wrote -le 8 ]] || fail "квота /tmp: $out"
grep -q "tmp_mib" <<<"$(console ps)" || fail "ps без tmp_mib: $(console ps)"
before=$(pid)
curl -sf --max-time 5 "$app/crash" >/dev/null || true
# Свои файлы Bun в /tmp удаляются вместе с записанными.
wait_log "app: removed [0-9]* files it left in /tmp" 60 || fail "файлы /tmp не удалены: $(grep -a 'app' "$log" | tail -3)"
gone=$(grep -ao "app: removed [0-9]* files it left in /tmp" "$log" | tail -1 | awk '{ print $3 }')
((gone >= wrote)) || fail "удалено $gone файлов из $wrote"
for ((i = 0; i < 60; i++)); do
    now=$(pid) && [[ -n $now && $now != "$before" ]] && break
    sleep 1
done
out=$(curl -sf --max-time 30 "$app/fill?mb=20")
[[ ${out% *} == "$wrote" ]] || fail "после перезапуска квота не свободна: $out"
echo "ok   /tmp: квота 8 МиБ — $wrote файлов по 1 МиБ и ENOSPC, после падения файлы удалены, квота свободна"
# Замена экземпляра слушает сразу: прежний процесс ничто не держит.
log_lacks "EADDRINUSE" || fail "замена не получила порт: $(grep -a -m1 -B2 EADDRINUSE "$log")"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
true
