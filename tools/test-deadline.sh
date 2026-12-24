#!/usr/bin/env bash
# Жёсткий срок ответа программы (аудит F8, manifests/deadline.toml: срок 1 с
# и запас ядра 1 с) в QEMU:
#   - быстрый запрос проходит, программа видит X-WSOS-Deadline;
#   - программа не начала ответ к сроку с запасом — клиенту 504 через ~2 с,
#     а не через 60 с; программа получает обрыв (req.signal);
#   - восемь долгих запросов при пределе 4 не держат места: все получают
#     504, следующий запрос проходит;
#   - 504 по сроку не выводит экземпляр в карантин и не перезапускает его;
#   - запрос, который занял процессор (/cpu), тоже получает 504 по сроку,
#     а программа после вычислений снова отвечает (без перезапуска).
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip deadline: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
keys=out/test-deadline-ssh
rm -rf "$keys"
mkdir -p "$keys"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
source tools/qemu-server.sh
export ROOTFS=$rootfs MANIFEST=manifests/deadline.toml MEMORY=3G CPU=max TIMEOUT=300 APP_PORT=3000
start_server deadline
trap 'rm -rf "$keys"; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
app=http://127.0.0.1:$((HOST_PORT + 2))
console() {
    timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
metric() { console metrics | awk -v k="$1" '$1 == k { print $2 }'; }
# Код ответа и время в секундах.
timed() { curl --silent --output /dev/null --max-time 70 --write-out '%{http_code} %{time_total}' "$app$1" || true; }
for ((i = 0; i < 180; i++)); do
    curl --silent --fail --max-time 2 "$app/" >/dev/null && break
    sleep 1
done
curl --silent --fail --max-time 2 "$app/" >/dev/null || fail "приложение не отвечает: $(grep -a 'app\|apps:' "$log" | tail -3)"
# Прогрев: Bun под TCG первые запросы обрабатывает медленно.
for ((i = 0; i < 20; i++)); do curl --silent --max-time 10 "$app/work?ms=1" >/dev/null || true; done

read -r code secs <<<"$(timed "/work?ms=100")"
[[ $code == 200 ]] || fail "быстрый запрос: $code"
deadline=$(curl --silent --max-time 10 "$app/headers" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("x-wsos-deadline", ""))')
[[ -n $deadline ]] || fail "программа не видит X-WSOS-Deadline"
echo "ok   быстрый запрос — 200 за $secs с, X-WSOS-Deadline у программы"

aborted0=$(curl --silent --max-time 10 "$app/stats" | python3 -c 'import json,sys; print(json.load(sys.stdin)["aborted"])')
read -r code secs <<<"$(timed "/work?ms=30000")"
[[ $code == 504 ]] || fail "долгий запрос: $code за $secs с вместо 504"
python3 -c 'import sys; sys.exit(0 if 1.5 <= float(sys.argv[1]) < 10 else 1)' "$secs" || fail "504 через $secs с, а не через ~2 с"
sleep 1
aborted1=$(curl --silent --max-time 10 "$app/stats" | python3 -c 'import json,sys; print(json.load(sys.stdin)["aborted"])')
((aborted1 > aborted0)) || fail "программа не узнала об обрыве (aborted $aborted0 → $aborted1)"
echo "ok   долгий запрос — 504 через $secs с, программа получила обрыв"

start=$(date +%s.%N)
runs=$(for i in 1 2 3 4 5 6 7 8; do curl --silent --output /dev/null --max-time 70 --write-out '%{http_code} %{time_total}\n' "$app/work?ms=60000" & done; wait)
codes=$(cut -d' ' -f1 <<<"$runs")
times=$(cut -d' ' -f2 <<<"$runs" | sort -n | awk '{ printf "%.1f ", $1 }')
took=$(python3 -c 'import sys,time; print(round(time.time() - float(sys.argv[1]), 1))' "$start")
bad=$(grep -cv '^504$' <<<"$codes" || true)
((bad == 0)) || fail "восемь долгих запросов: $(sort <<<"$codes" | uniq -c | tr '\n' ' ')"
# Ведущий промах кэша — 2 с, затем четыре по пределу и три после них: ~6 с.
# По одному (ждущие кэша становились ведущими по очереди) — 16 с.
python3 -c 'import sys; sys.exit(0 if float(sys.argv[1]) < 10 else 1)' "$took" || fail "восемь долгих запросов заняли $took с (ответы через: $times с)"
read -r code secs <<<"$(timed "/work?ms=10")"
[[ $code == 200 ]] || fail "после долгих запросов: $code"
echo "ok   восемь долгих запросов при пределе 4 — все 504 за $took с (ответы через: $times с), следующий запрос — 200"

# Пять раз: срок не должен зависеть от того, где в этот миг поток программы.
all=""
for ((k = 0; k < 5; k++)); do
    read -r code secs <<<"$(timed "/cpu?ms=6000")"
    [[ $code == 504 ]] || fail "запрос с вычислениями №$((k + 1)): $code за $secs с вместо 504"
    all+="$secs "
    for ((i = 0; i < 60; i++)); do
        [[ $(curl --silent --output /dev/null --max-time 5 --write-out '%{http_code}' "$app/work?ms=1" || true) == 200 ]] && break
        sleep 1
    done
    read -r code _ <<<"$(timed "/work?ms=1")"
    [[ $code == 200 ]] || fail "программа не отвечает после вычислений: $code"
done
echo "ok   запрос с вычислениями — пять раз 504 (через: $all с), после них программа отвечает"

exceeded=$(metric gw_deadline_exceeded)
((exceeded >= 14)) || fail "gw_deadline_exceeded $exceeded, ждали не меньше 14"
quarantined=$(metric gw_instance_quarantined)
restarted=$(metric gw_instance_restarted)
[[ $quarantined == 0 && $restarted == 0 ]] || fail "экземпляр в карантине ($quarantined) или перезапущен ($restarted) из-за 504 по сроку"
starts=$(grep -ac "app\[[0-9]*\]: started" "$log")
((starts == 1)) || fail "программа запускалась $starts раз"
echo "ok   gw_deadline_exceeded $exceeded; карантина и перезапусков нет"
