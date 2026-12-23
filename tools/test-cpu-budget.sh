#!/usr/bin/env bash
# Бюджет процессора на программу (аудит F8, manifests/cpu-budget.toml) в QEMU
# с двумя ядрами:
#   - вычисления у capped (25% одного ядра) получают не больше четверти
#     ядра по счёту программы, но и не заметно меньше;
#   - бюджет один на оба экземпляра: два запроса параллельно у capped —
#     снова четверть ядра, у free (по умолчанию) — больше;
#   - пока capped упирается в бюджет, free и консоль отвечают быстро;
#   - capped замедляется, но не завершается и не перезапускается;
#   - перезапуск capped (restart с консоли) счёт не обнуляет.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip cpu-budget: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
keys=out/test-cpu-budget-ssh
S_DIR=$keys
rm -rf "$keys"
mkdir -p "$keys"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
source tools/qemu-server.sh
# Второй внешний порт (free, 3100) — через проброс TLS_PORT tools/qemu.sh.
export ROOTFS=$rootfs MANIFEST=manifests/cpu-budget.toml MEMORY=3G CPU=max SMP=${SMP:-2} TIMEOUT=600 APP_PORT=3000 TLS_PORT=3100
start_server cpu-budget
trap 'rm -rf "$keys"; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
capped=http://127.0.0.1:$((HOST_PORT + 2))
free=http://127.0.0.1:$((HOST_PORT + 3))
console() {
    timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
metric() { console metrics | awk -v k="$1" '$1 == k { print $2 }'; }
# Время ответа в секундах (код не 200 — провал).
timed() {
    local out
    out=$(curl --silent --output /dev/null --max-time 120 --write-out '%{http_code} %{time_total}' "$1" || true)
    [[ ${out%% *} == 200 ]] || fail "$1: ${out:-нет ответа}"
    echo "${out#* }"
}
ge() { python3 -c 'import sys; sys.exit(0 if float(sys.argv[1]) >= float(sys.argv[2]) else 1)' "$1" "$2"; }
for url in "$capped" "$free"; do
    for ((i = 0; i < 240; i++)); do
        curl --silent --fail --max-time 2 "$url/" >/dev/null && break
        sleep 1
    done
    curl --silent --fail --max-time 2 "$url/" >/dev/null || fail "$url не отвечает: $(grep -a 'app\|apps:' "$log" | tail -3)"
done
# Оба экземпляра capped готовы (каждый отвечает на свой /stats по очереди).
sleep 5

# Время на счёте программы (мс, `ps`: строка «cpu ИМЯ: … used N ms …»).
used() {
    local out k
    for ((k = 0; k < 3; k++)); do
        out=$(console ps 2>/dev/null | awk -v name="cpu $1:" 'index($0, name) == 1 { for (i = 1; i < NF; i++) if ($i == "used") print $(i + 1) }') || true
        [[ -n $out ]] && { echo "$out"; return; }
        sleep 2
    done
    fail "нет строки бюджета $1 в ps консоли"
}
now() { date +%s.%N; }
# Сколько раз потоки программы ждали пополнения (`ps`: «throttled N ms (K times»).
throttled_ms() { console ps | awk -v name="cpu $1:" 'index($0, name) == 1 { for (i = 1; i < NF; i++) if ($i == "throttled") print $(i + 1) }'; }
# Доля одного ядра, которую программа получила за время от $2 (used — $3).
share() { python3 -c 'import sys,time; print(round((float(sys.argv[3]) - float(sys.argv[2])) / 1000 / (time.time() - float(sys.argv[1])), 2))' "$2" "$3" "$(used "$1")"; }
# Вычисления: n запросов параллельно, каждый — своё n (кэш их не склеивает).
burn() {
    local url=$1 count=$2 size=$3 pids=() k out=$S_DIR/burn
    for ((k = 0; k < count; k++)); do
        curl --silent --output /dev/null --max-time 300 --write-out '%{http_code} %{time_total}\n' "$url/hash?n=$((size + k))" >"$out.$k" &
        pids+=($!)
    done
    for k in "${pids[@]}"; do wait "$k" || true; done
    for ((k = 0; k < count; k++)); do
        [[ $(cut -d' ' -f1 "$out.$k") == 200 ]] || fail "$url: вычисления №$((k + 1)) из $count: $(cat "$out.$k")"
    done
}

# Размер вычислений: у free (прогретого) — не меньше 1 с. Время по часам
# сравнивать нельзя: холодный Bun (JIT) тратит на те же шаги в разы больше
# процессора, поэтому дальше — доля ядра по счёту программы.
n=4000000
while :; do
    t=$(timed "$free/hash?n=$n")
    ge "$t" 1.0 && break
    n=$((n * 2))
    ((n <= 4000000000)) || fail "вычисления у free быстрее 1 с даже при n=$n"
done

# Доля ядра у capped за `burn capped …`. В QEMU без KVM машина изредка стоит
# секунды целиком, и это время идёт на счёт как процессор программы: замер
# сверх квоты повторяется один раз (оба значения — в выводе).
capped_share() {
    local t0 u0 s
    t0=$(now) u0=$(used capped)
    burn "$capped" "$@"
    s=$(share capped "$t0" "$u0")
    if ! ge 0.31 "$s"; then
        echo "note: capped — $s ядра, повтор замера (остановка QEMU?)" >&2
        t0=$(now) u0=$(used capped)
        burn "$capped" "$@"
        s=$(share capped "$t0" "$u0")
    fi
    echo "$s"
}

# Один запрос у capped: не больше четверти ядра (с запасом на долг тика),
# но и не заметно меньше — квота выдаётся. Размер — половина: холодный
# экземпляр при четверти ядра должен уложиться в предел ответа (60 с).
t0=$(now)
s1=$(capped_share 1 $((n / 2))) || { echo "$s1"; exit 1; }
ge 0.31 "$s1" || fail "capped получил $s1 ядра при квоте 0.25"
# Нижняя граница — только «квота выдаётся»: QEMU без KVM задерживает тики
# на секунды, пока программа считает, и это время не идёт на счёт
# (`user_cpu_stolen_us`), так что доля по счёту бывает заметно меньше.
ge "$s1" 0.1 || fail "capped получил только $s1 ядра при квоте 0.25"
echo "ok   один запрос у capped (25%): $s1 ядра за $(python3 -c 'import sys,time; print(round(time.time() - float(sys.argv[1]), 1))' "$t0") с"

# Два запроса параллельно (два экземпляра): бюджет общий — снова четверть.
# Каждый вчетверо меньше одиночного: при общем бюджете они идут вдвое
# дольше, а холодный второй экземпляр (JIT) тратит на те же шаги в разы
# больше процессора — и всё должно уложиться в предел ответа 60 с.
s2=$(capped_share 2 $((n / 8 + 10))) || { echo "$s2"; exit 1; }
ge 0.31 "$s2" || fail "два запроса у capped получили $s2 ядра: бюджет не общий на экземпляры?"
echo "ok   два запроса у capped параллельно: $s2 ядра — бюджет общий на экземпляры"

# У free (по умолчанию) те же два запроса не упираются в бюджет.
t0=$(now) u0=$(used free) f0=$(throttled_ms free)
burn "$free" 2 $((n + 20))
sf=$(share free "$t0" "$u0")
# Доля free по счёту в QEMU без KVM ненадёжна (тики задерживаются, см. выше):
# проверка — что квота по умолчанию её почти не ограничивала. На одном ядре
# (SMP=1) она — 80%, но остальное ядро отдаёт, пока само простаивает: раньше
# free ждала пятую часть времени. У capped ожидание — три четверти.
f1=$(throttled_ms free)
waited=$(python3 -c 'import sys,time; print(round((float(sys.argv[2]) - float(sys.argv[1])) / 1000 / (time.time() - float(sys.argv[3])), 2))' "$f0" "$f1" "$t0")
ge 0.1 "$waited" || fail "free ждала пополнения $waited времени при квоте по умолчанию"
echo "ok   два запроса у free (по умолчанию): $sf ядра, ждала пополнения $waited времени"

# Пока capped упирается в бюджет, free и консоль отвечают.
(curl --silent --output /dev/null --max-time 300 "$capped/hash?n=$((n * 2))" || true) &
hog1=$!
(curl --silent --output /dev/null --max-time 300 "$capped/hash?n=$((n * 2 + 1))" || true) &
hog2=$!
sleep 2
times=()
for ((i = 0; i < 10; i++)); do
    times+=("$(timed "$free/work?ms=1")")
done
# Медиана: QEMU без KVM задерживает тики на секунды, пока программа считает
# (CPU 0 тогда не возвращается к исполнителю), — и без бюджета тоже. Худший
# — для сведения.
read -r median worst < <(printf '%s\n' "${times[@]}" | sort -n | awk '{ v[NR] = $1 } END { print v[5], v[10] }')
c_start=$(date +%s.%N)
console ps >/dev/null || fail "консоль не отвечает, пока capped упирается в бюджет"
c_took=$(python3 -c 'import sys,time; print(round(time.time() - float(sys.argv[1]), 2))' "$c_start")
ge 0.5 "$median" || fail "free отвечал за $median с (медиана; худший $worst с), пока capped упирался в бюджет"
echo "ok   пока capped упирается в бюджет: free отвечает за $median с (медиана; худший $worst с), консоль — за $c_took с"
wait "$hog1" "$hog2"

throttles=$(metric user_cpu_throttles)
((throttles > 0)) || fail "user_cpu_throttles $throttles: потоки не ждали пополнения"
restarted=$(metric gw_instance_restarted)
[[ $restarted == 0 ]] || fail "экземпляр перезапущен ($restarted) из-за бюджета"
line=$(console ps | grep '^cpu capped:') || fail "нет строки бюджета capped в ps"
echo "ok   capped замедлялся, но не перезапускался (user_cpu_throttles $throttles); $line"

# Перезапуск capped не обнуляет счёт.
used_before=$(awk '{ for (i = 1; i < NF; i++) if ($i == "used") print $(i + 1) }' <<<"$line")
console restart capped >/dev/null || fail "restart capped"
for ((i = 0; i < 240; i++)); do
    curl --silent --fail --max-time 2 "$capped/" >/dev/null && break
    sleep 1
done
line2=$(console ps | grep '^cpu capped:') || fail "нет строки бюджета capped в ps после перезапуска"
used_after=$(awk '{ for (i = 1; i < NF; i++) if ($i == "used") print $(i + 1) }' <<<"$line2")
((used_after >= used_before)) || fail "перезапуск обнулил счёт capped: $used_before → $used_after мс"
echo "ok   перезапуск capped счёт не обнуляет: $used_before → $used_after мс"
! grep -aq "panic" "$log" || fail "паника ядра"
echo "ok   cpu-budget"
