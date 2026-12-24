#!/usr/bin/env bash
# Занятый цикл событий экземпляра (аудит F8, manifests/loop-stall.toml: два
# экземпляра, срок 1 с) в QEMU:
#   - /cpu держит цикл событий одного экземпляра; клиент получает 504 по
#     сроку, а программа ещё считает;
#   - пока он считает, новые запросы идут другому экземпляру: все 200, ни
#     одного 504 (раньше после 504 нагрузка обоих была 0 — и половина
#     запросов ждала за вычислением до срока);
#   - экземпляр выводится из выбора (gw_instance_stalls), но не попадает в
#     карантин и не перезапускается, а после вычислений возвращается.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip loop-stall: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
keys=out/test-loop-stall-ssh
rm -rf "$keys"
mkdir -p "$keys"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
source tools/qemu-server.sh
export ROOTFS=$rootfs MANIFEST=manifests/loop-stall.toml MEMORY=3G CPU=max TIMEOUT=300 APP_PORT=3000
start_server loop-stall
trap 'rm -rf "$keys"; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
app=http://127.0.0.1:$((HOST_PORT + 2))
console() {
    timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
metric() { console metrics | awk -v k="$1" '$1 == k { print $2 }'; }
for ((i = 0; i < 180; i++)); do
    curl --silent --fail --max-time 2 "$app/" >/dev/null && break
    sleep 1
done
curl --silent --fail --max-time 2 "$app/" >/dev/null || fail "приложение не отвечает: $(grep -a 'app\|apps:' "$log" | tail -3)"
# Прогрев обоих экземпляров: Bun под TCG первые запросы обрабатывает медленно.
for ((i = 0; i < 40; i++)); do curl --silent --max-time 10 "$app/work?ms=1" >/dev/null || true; done

# /cpu на 20 с: 504 через ~2 с, а экземпляр считает дальше.
read -r code secs < <(curl --silent --output /dev/null --max-time 70 --write-out '%{http_code} %{time_total}\n' "$app/cpu?ms=20000")
[[ $code == 504 ]] || fail "/cpu: $code за $secs с вместо 504"
# Выбор видит занятость не сразу (порог 2 с от начала вычислений, опрос 0,25 с).
sleep 1
# По три одновременно: у свободного экземпляра тоже есть запросы в работе,
# и выбор по наименьшей нагрузке сам занятый не обойдёт.
codes=""
slow=0
for ((i = 0; i < 4; i++)); do
    runs=$(for k in 1 2 3; do curl --silent --output /dev/null --max-time 70 --write-out '%{http_code} %{time_total}\n' "$app/work?ms=300" & done; wait)
    codes+="$(cut -d' ' -f1 <<<"$runs" | tr '\n' ' ')"
    slow=$((slow + $(awk '$2 >= 1.5' <<<"$runs" | wc -l)))
done
bad=$(tr ' ' '\n' <<<"$codes" | grep -cv '^200$\|^$' || true)
((bad == 0)) || fail "пока один экземпляр считает, ответы: $codes"
stalled=$(metric gw_instance_stalled)
stalls=$(metric gw_instance_stalls)
((stalls >= 1 && stalled == 1)) || fail "занятый экземпляр не выведен из выбора (gw_instance_stalled $stalled, gw_instance_stalls $stalls)"
echo "ok   пока один экземпляр считает после 504 — 12 запросов (по три разом) к другому, все 200 (дольше 1,5 с: $slow)"

for ((i = 0; i < 120; i++)); do
    [[ $(metric gw_instance_stalled) == 0 ]] && break
    sleep 1
done
[[ $(metric gw_instance_stalled) == 0 ]] || fail "экземпляр не вернулся в выбор после вычислений"
quarantined=$(metric gw_instance_quarantined)
restarted=$(metric gw_instance_restarted)
[[ $quarantined == 0 && $restarted == 0 ]] || fail "экземпляр в карантине ($quarantined) или перезапущен ($restarted)"
starts=$(grep -ac "app\.[01]\[[0-9]*\]: started" "$log" || true)
((starts == 2)) || fail "экземпляры запускались $starts раз, ждали 2"
for ((i = 0; i < 6; i++)); do
    [[ $(curl --silent --output /dev/null --max-time 10 --write-out '%{http_code}' "$app/work?ms=1") == 200 ]] || fail "после вычислений запрос №$((i + 1)) не 200"
done
echo "ok   после вычислений экземпляр снова в выборе; карантина и перезапусков нет"
echo "ok   loop-stall"
