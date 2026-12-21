#!/usr/bin/env bash
# Сценарии нагрузки этапа 2 (tools/load.py) против ядра (порт 8080, свой
# HTTP-сервер) и Bun (userland/js/load.js на порту 3000) в одном запуске QEMU.
# Результаты: out/load/<сценарий>.json и сводка out/load/summary.txt.
#   SCALE  множитель частот (по умолчанию 1 — под QEMU без KVM)
#   ONLY   только сценарии, имена которых содержат эту строку
#   TARGET адрес сервера с WS-OS вместо QEMU (порты 8080 и 3000)
#   OUT    каталог результатов (по умолчанию out/load)
#
# Под TCG числа занижены во много раз и годятся только для сравнения версий
# ядра между собой; базовая линия для решений — на сервере (KVM).
set -euo pipefail
cd "$(dirname "$0")/.."
LIBC=musl
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -n ${TARGET:-} || -x $BUN ]] || { echo "skip load: нет $BUN"; exit 0; }
if [[ -n ${TARGET:-} ]]; then
    # Сервер с WS-OS (tools/hetzner.sh deploy с BUN=1 APP=load.js): QEMU не нужен.
    fail() { echo "FAIL $*" >&2; exit 1; }
    url=http://$TARGET:8080
    app=http://$TARGET:3000
    metric() { curl --silent --fail --max-time 5 "$url/metrics" | awk -v m="$1" '$1 == m { print $2 }'; }
else
    rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
    source tools/qemu-server.sh
    export ROOTFS=$rootfs MEMORY=2G CPU=max TIMEOUT=300
    APP_PORT=3000 WSOS_INIT="/bin/bun /app/load.js" start_server load
    app=http://127.0.0.1:$((HOST_PORT + 2))
fi
for ((i = 0; i < 120; i++)); do
    curl --silent --fail --max-time 5 "$app/" >/dev/null && break
    sleep 1
done
curl --silent --fail --max-time 5 "$app/" >/dev/null || fail "Bun не отвечает на $app"

scale=${SCALE:-1}
r() { python3 -c "print(max(0.5, $1 * $scale))"; }
out=${OUT:-out/load}
mkdir -p "$out"
summary=$out/summary.txt
[[ -z ${ONLY:-} ]] && : >"$summary"
# scenario <имя> <url> <аргументы load.py…>
scenario() {
    local name=$1 target=$2
    shift 2
    [[ -n ${ONLY:-} && $name != *$ONLY* ]] && return 0
    local conn=()
    [[ $name == kernel-* ]] && conn=(--conn-metric conn_active)
    python3 tools/load.py "$target" "$@" "${conn[@]}" --label "$name" --metrics "$url/metrics" --out "$out/$name.json" | tee -a "$summary"
    # Пауза: закрытые соединения освобождают слоты.
    sleep 5
    curl --silent --fail --max-time 10 "$url/healthz" >/dev/null || fail "/healthz после $name"
}

# Ядро: статический ответ (свой HTTP-сервер, 8 слотов, 4 на адрес).
scenario kernel-step "$url/healthz" step --rates "$(r 40),$(r 80),$(r 160),$(r 320)" --step 10
scenario kernel-burst "$url/healthz" burst --rate "$(r 10)" --burst-rate "$(r 200)" --burst-at 5 --burst-len 2 --duration 15
scenario kernel-slow "$url/healthz" slow --rate "$(r 10)" --clients 8 --duration 20
scenario kernel-connflood "$url/healthz" connflood --rate "$(r 10)" --clients 16 --duration 20
# Bun: новое соединение на запрос и keep-alive.
scenario bun-step "$app/" step --rates "$(r 2),$(r 4),$(r 8),$(r 16)" --step 10
scenario bun-step-keepalive "$app/" step --keepalive --rates "$(r 4),$(r 8),$(r 16),$(r 32)" --step 10
scenario bun-burst "$app/" burst --rate "$(r 3)" --burst-rate "$(r 40)" --burst-at 5 --burst-len 2 --duration 20
scenario bun-slow "$app/" slow --rate "$(r 3)" --clients 8 --duration 20
scenario bun-keepalive-hold "$app/" keepalive --rate "$(r 3)" --clients 12 --duration 20
scenario bun-degrade "$app/" degrade --rate "$(r 3)" --delays 0,300,2000 --duration 30 --degrade-url "$app/degrade"
scenario bun-connflood "$app/" connflood --rate "$(r 3)" --clients 32 --duration 20

# Бюджет соединений Bun (около 52) исчерпан медленным апстримом: соединения
# ждут в очереди, а не крутят accept (раньше — ENOBUFS при готовности EPOLLIN,
# 2 млн вызовов в секунду).
if [[ -z ${ONLY:-} || bun-budget == *$ONLY* ]]; then
    before=$(metric user_syscalls)
    curl --silent --fail --max-time 10 "$app/degrade?ms=8000" >/dev/null
    python3 tools/load.py "$app/" steady --rate 8 --duration 20 --timeout 30 --label bun-budget \
        --metrics "$url/metrics" --out "$out/bun-budget.json" | tee -a "$summary"
    curl --silent --fail --max-time 10 "$app/degrade?ms=0" >/dev/null
    calls=$(($(metric user_syscalls) - before))
    echo "     bun-budget: $calls системных вызовов за сценарий"
    ((calls < 300000)) || fail "bun-budget: $calls вызовов — accept крутится"
fi

curl --silent --fail --max-time 10 "$url/healthz" >/dev/null || fail "/healthz в конце"
echo "ok   load: $(grep -c . "$summary") строк в $summary; ядро живо, куча $(metric heap_used) байт, пик $(metric heap_peak)"
