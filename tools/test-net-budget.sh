#!/usr/bin/env bash
# Бюджет сети программы в QEMU (manifests/net-budget.toml,
# kernel/src/user/netbudget.rs):
#   - outbound_conns: из 20 соединений сразу открываются 5 на программу,
#     остальным — отказ; закрытые места возвращают;
#   - outbound_conns_min: 60 соединений подряд — не больше минутного запаса;
#   - outbound_kib_s: два экземпляра льют TCP и UDP на разрешённый адрес —
#     приёмник на хосте видит вместе не больше предела, соединения не рвутся;
#   - response_kib_s: большой ответ идёт со скоростью предела и целиком;
#   - p99 ответов соседней программы под этим потоком близко к одиночному;
#   - kernel_heap_kib: фоновая программа без порта открывает и держит
#     соединения до своего предела кучи ядра (2 МиБ), причина отказа — в логе;
#     остальные проверки идут рядом с ней;
#   - перезапуск программы счёт соединений в минуту не пополняет.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip net-budget: нет $BUN"; exit 0; }
source tools/env.sh
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
source tools/qemu-server.sh
mkdir -p out
work=$(mktemp -d out/test-net-budget.XXXXXX)
python3 -I tools/net-sink.py "$work/sink" &
sink=$!
trap 'kill $sink; rm -rf -- "$work"' EXIT
for ((i = 0; i < 50; i++)); do [[ -s $work/sink ]] && break; sleep 0.1; done
read -r tcp udp _ <"$work/sink"
sed -e "s/:SINK_TCP\"/:$tcp\"/; s/:SINK_UDP\"/:$udp\"/; s/SINK_TCP=SINK_TCP/SINK_TCP=$tcp/; s/SINK_UDP=SINK_UDP/SINK_UDP=$udp/; s/10.0.2.2:SINK_TCP/10.0.2.2:$tcp/" \
    manifests/net-budget.toml >"$work/manifest.toml"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$work/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$work/client"
cp "$work/client.pub" "$work/authorized_keys"
export WSOS_SSH_DIR=$work
export ROOTFS=$rootfs MANIFEST=$work/manifest.toml MEMORY=2G CPU=max SMP=2 TIMEOUT=300 APP_PORT=3000 TLS_PORT=3100
start_server net-budget
trap 'kill $sink $qemu 2>/dev/null; wait $qemu 2>/dev/null || true; rm -rf -- "$work"' EXIT
app=http://127.0.0.1:$((HOST_PORT + 2))
hog=http://127.0.0.1:$((HOST_PORT + 3))
console() {
    timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$work/client" wsos@127.0.0.1 "$@" </dev/null
}
get() { curl --silent --fail --max-time 100 "$1" || fail "нет ответа $1"; }
up() {
    for ((i = 0; i < 240; i++)); do
        curl --silent --fail --max-time 2 "$1" >/dev/null && return 0
        sleep 1
    done
    fail "$1 не отвечает: $(grep -a 'app\|hog\|apps:' "$log" | tail -3)"
}
up "$app/whoami"
up "$hog/"
sleep 5
latency() { # p99 из 200 запросов, мс
    for ((i = 0; i < 200; i++)); do
        curl --silent --fail --max-time 10 --output /dev/null --write-out '%{time_total}\n' "$app/whoami" || return 1
    done | sort -n | awk '{ t[NR] = $1 } END { if (NR != 200) exit 1; printf "%d\n", t[198] * 1000 }'
}
alone=$(latency) || fail "соседка не ответила"

for ((i = 0; i < 60; i++)); do
    grep -aq "worker: open" "$log" && break
    sleep 1
done
read -r ok no <<<"$(grep -ao 'worker: open [0-9]* refused [0-9]*' "$log" | head -1 | awk '{ print $3, $5 }')"
((ok >= 8 && ok <= 21 && ok + no == 40)) || fail "куча фоновой программы: открыто $ok, отказано $no"
grep -aq "worker: connect refused: kernel_heap_kib is used up" "$log" || fail "нет причины отказа в логе"
echo "ok   kernel_heap_kib: фоновая программа держит $ok соединений из 40, причина отказа — в логе"

read -r ok no <<<"$(get "$hog/hold?n=20")"
[[ $ok == 5 && $no == 15 ]] || fail "outbound_conns: открыто $ok, отказано $no"
for _ in 1 2 3 4 5 6; do get "$hog/release" >/dev/null; done
for ((i = 0; i < 30; i++)); do
    console ps | grep -q "^net hog:.*connections 0 of 5" && break
    sleep 1
done
((i < 30)) || fail "места закрытых соединений не вернулись: $(console ps | grep '^net hog')"
echo "ok   outbound_conns: открыто $ok из 20, после закрытия места свободны"

start=$SECONDS
read -r ok no <<<"$(get "$hog/churn?n=60")"
# 25 осталось в запасе, ещё одно — за каждые две секунды с первого опыта.
((ok <= 25 + (SECONDS - start + 40) / 2 && ok >= 1 && no >= 1)) || fail "outbound_conns_min: открыто $ok, отказано $no"
[[ $(metric user_outbound_conns_denied) -ge $((15 + no)) ]] || fail "user_outbound_conns_denied"
console restart hog >/dev/null || fail "restart hog"
sleep 3
up "$hog/"
read -r after _ <<<"$(get "$hog/churn?n=60")"
((after < 30)) || fail "перезапуск пополнил счёт соединений: $after"
echo "ok   outbound_conns_min: подряд $ok из 60, после перезапуска $after"

t=$(curl --silent --fail --max-time 60 --output "$work/big" --write-out '%{time_total}' "$hog/big?mb=3") || fail "большой ответ"
[[ $(stat -c %s "$work/big") == $((3 << 20)) ]] || fail "большой ответ не целиком"
python3 -I -c 'import sys; sys.exit(not 4.5 <= float(sys.argv[1]) <= 30)' "$t" || fail "response_kib_s: 3 МиБ за $t с при 512 КиБ/с"
echo "ok   response_kib_s: 3 МиБ за $t с (512 КиБ/с)"

# Два экземпляра, и ни одно место не берётся из outbound_conns.
ok=0
for _ in 1 2 3 4; do
    read -r n _ <<<"$(get "$hog/hold?n=10&base")"
    ok=$((ok + n))
done
[[ $ok == 3 ]] || fail "outbound_conns_to: к базе открыто $ok вместо 3"
console ps | grep -q "^net hog:.*127.0.0.1:3306 3 of 3" || fail "ps: $(console ps | grep '^net hog')"
# Последовательный порт отстаёт от ответов.
for ((i = 0; i < 20; i++)); do
    grep -aq "base: open 3" "$log" && grep -aq "hog: connect refused: outbound_conns_to is used up" "$log" && break
    sleep 1
done
grep -aq "base: open 3" "$log" || fail "база не видела соединений"
grep -aq "base: open 4" "$log" && fail "у базы больше трёх соединений"
grep -aq "hog: connect refused: outbound_conns_to is used up" "$log" || fail "нет строки об отказе outbound_conns_to"
for _ in 1 2 3 4 5 6; do get "$hog/release" >/dev/null; done
for ((i = 0; i < 30; i++)); do
    console ps | grep -q "^net hog:.*127.0.0.1:3306 0 of 3" && break
    sleep 1
done
((i < 30)) || fail "места у базы не вернулись: $(console ps | grep '^net hog')"
echo "ok   outbound_conns_to: к базе на этой машине $ok из 40 от двух экземпляров, 5 мест из 8 — соседям"

for _ in 1 2 3 4 5 6; do get "$hog/start" >/dev/null; done
sleep 15
read -r _ _ t0 u0 s0 <"$work/sink"
loaded=$(latency) || fail "соседка не ответила под потоком"
sleep 10
read -r _ _ t1 u1 s1 <"$work/sink"
rate=$(python3 -I -c 'import sys; a = [float(x) for x in sys.argv[1:]]; print(int((a[0] + a[1] - a[2] - a[3]) / (a[4] - a[5]) / 1024))' "$t1" "$u1" "$t0" "$u0" "$s1" "$s0")
((t1 > t0 && u1 > u0)) || fail "поток не идёт: TCP $((t1 - t0)), UDP $((u1 - u0))"
((rate >= 300 && rate <= 1126)) || fail "outbound_kib_s = 1024, а приёмник видит $rate КиБ/с"
echo "ok   outbound_kib_s: $rate КиБ/с от двух экземпляров (предел 1024; TCP $(((t1 - t0) >> 10)) КиБ, UDP $(((u1 - u0) >> 10)) КиБ)"
((loaded <= alone * 3 + 50)) || fail "p99 соседки: одна — $alone мс, под потоком — $loaded мс"
echo "ok   соседка: p99 $alone мс одна, $loaded мс под потоком"
console ps | grep '^net hog'
grep -aq "worker: still open $(grep -ao 'worker: open [0-9]*' "$log" | head -1 | awk '{ print $3 }')$" <(tr -d '\r' <"$log") ||
    fail "фоновая программа потеряла соединения: $(grep -a 'worker: still' "$log" | tail -1)"
grep -q "EXCEPTION\|panicked" "$log" && fail "ошибка в логе ядра"
true
