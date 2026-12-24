#!/usr/bin/env bash
# Управляющий процесс в shadow mode (этап 8, manifests/control.toml) в QEMU:
#   - нагрузка растёт от 2 до 30 запросов/с по окнам 10 с; управляющий
#     процесс (userland/js/control.js) прогнозирует RPS и p95 следующего окна,
#     ядро сравнивает прогноз с фактом и с базовым уровнем «как в прошлом окне»;
#   - предложения параметров в режиме shadow записаны в журнал, но не
#     применены (gw_limit_max — статическое значение);
#   - запись в /sys/wsos программе без control в манифесте — EACCES;
#   - консоль: params, journal, forecast, history.
#
#   tools/test-control.sh measure [МИНУТ]   замер вместо проверки: нагрузка —
#       синусоида с периодом 2 мин (12 окон), RATE_MID ± RATE_AMP запросов/с
#       (по умолчанию 16 ± 14; PROFILE=release — ядро без отладки), сезон
#       Holt-Winters — 12 окон; итог — ошибки прогноза и базы, допуск к
#       управлению, история в out/control-history.csv.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip control: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
keys=out/test-control-ssh
rm -rf "$keys"
mkdir -p "$keys"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
source tools/qemu-server.sh
manifest=manifests/control.toml
if [[ ${1:-} == measure ]]; then
    manifest=out/control-measure.toml
    sed 's/SEASON=360/SEASON=12/' manifests/control.toml >"$manifest"
fi
export ROOTFS=$rootfs MANIFEST=$manifest MEMORY=3G CPU=max TIMEOUT=300 APP_PORT=3000
start_server control
trap 'rm -rf "$keys"; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
app=http://127.0.0.1:$((HOST_PORT + 2))
console() {
    timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
for ((i = 0; i < 180; i++)); do
    grep -aq "control\[[0-9]*\]: control: forecasting" "$log" && curl --silent --fail --max-time 2 "$app/" >/dev/null && break
    sleep 1
done
log_has "control\[[0-9]*\]: control: forecasting" || fail "управляющий процесс не запустился: $(grep -a 'control' "$log" | tail -3)"

if [[ ${1:-} == measure ]]; then
    minutes=${2:-25}
    python3 -I - "$app" "$minutes" "${RATE_MID:-16}" "${RATE_AMP:-14}" <<'PY'
import math, sys, threading, time, urllib.request
url = sys.argv[1] + "/work?ms=20"
def one():
    try:
        urllib.request.urlopen(url, timeout=10).read()
    except Exception:
        pass
start = time.monotonic()
while time.monotonic() - start < float(sys.argv[2]) * 60:
    rate = float(sys.argv[3]) + float(sys.argv[4]) * math.sin(2 * math.pi * (time.monotonic() - start) / 120)
    threading.Thread(target=one, daemon=True).start()
    time.sleep(1 / max(rate, 1))
PY
    sleep 12
    console forecast | sed 's/^/     /'
    console history >out/control-history.csv || echo "FAIL ssh history: код $?, $(wc -c <out/control-history.csv) байт"
    grep -a "control\[[0-9]*\]: control: window" "$log" | tail -2 | sed 's/^/     /'
    echo "ok   замер: $(wc -l <out/control-history.csv) строк истории в out/control-history.csv"
    exit 0
fi

# Нагрузка: 9 окон по 10 с, от 2 до 30 запросов/с.
python3 -I - "$app" <<'PY'
import sys, threading, time, urllib.request
url = sys.argv[1] + "/work?ms=20"
def one():
    try:
        urllib.request.urlopen(url, timeout=10).read()
    except Exception:
        pass
for step in range(9):
    rate = 2 + step * 3.5
    end = time.monotonic() + 10
    while time.monotonic() < end:
        threading.Thread(target=one, daemon=True).start()
        time.sleep(1 / rate)
PY
sleep 12

forecast=$(console forecast) || fail "ssh forecast"
echo "$forecast" | sed 's/^/     /'
scored=$(awk '$1 == "windows_scored" { print $2 }' <<<"$forecast")
((scored >= 6)) || fail "окон с оценённым прогнозом $scored"
grep -q "^mode shadow" <<<"$forecast" || fail "режим не shadow"
fmae=$(awk '$1 == "forecast_mae_rps" { print $2 }' <<<"$forecast")
bmae=$(awk '$1 == "baseline_mae_rps" { print $2 }' <<<"$forecast")
echo "ok   прогноз: окон $scored, ошибка RPS прогноза $fmae против базы $bmae (рост нагрузки)"

history=$(console history 12) || fail "ssh history"
rows=$(tail -n +2 <<<"$history" | awk -F, '$9 != ""' | wc -l)
((rows >= 6)) || fail "в истории окон с прогнозом $rows: $history"
echo "ok   history: $rows окон с прогнозом (CSV для обучения вне машины)"

journal=$(console journal) || fail "ssh journal"
grep -q "gw_limit_max .* shadow: shadow mode" <<<"$journal" || fail "нет предложения в журнале: $journal"
params=$(console params) || fail "ssh params"
grep -q "^gw_limit_max 128 128 " <<<"$params" || fail "в shadow параметр изменился: $(grep gw_limit_max <<<"$params")"
echo "ok   shadow: предложение записано ($(grep -c shadow <<<"$journal") в журнале), gw_limit_max не изменён"

out=$(curl --silent --max-time 10 "$app/sys-write") || true
[[ $out == "error EACCES" ]] || fail "запись в /sys/wsos от приложения: $out"
echo "ok   приложение без control в манифесте: запись в /sys/wsos/params — EACCES"

grep -q "EXCEPTION\|panicked" "$log" && fail "ошибка в логе ядра"
grep -aq "control\[[0-9]*\]: control: /sys/wsos" "$log" && fail "запись в /sys/wsos не удалась: $(grep -a 'control: /sys' "$log" | head -2)"
echo "ok   control: forecasts $(metric forecasts), forecast_qualified $(metric forecast_qualified)"
