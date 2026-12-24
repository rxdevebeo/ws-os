#!/usr/bin/env bash
# Часы (kernel/src/clock.rs, крейт clock) в QEMU с тремя серверами времени на
# хосте (tools/ntp-mock.py):
#   1. CMOS отстаёт на час, частота TSC искажена: шаг вперёд при первой
#      сверке, дальше время сходится и поправка частоты найдена;
#   2. один сервер врёт на час — не верим; врут все после первой сверки — тоже;
#   3. машину остановили на 25 с (QMP stop/cont): время догнало шагом вперёд,
#      хотя серверы молчат;
#   4. CMOS спешит на 4 с: время замедляется и ни разу не идёт назад;
#   5. серверов нет: время — по RTC;
#   6. CMOS на час позади: после сверки ядро пишет время в RTC, и после
#      перезагрузки (в том же QEMU) без серверов часы верны;
#   7. перезагрузка сразу после паузы: отстали часы, а не RTC, и он не
#      переписывается их временем.
# Порты серверов — в manifests/clock.toml.
# Часы хоста должны идти ровно относительно счётчика процессора, по которому
# считает время гость: в WSL они бывают медленнее на проценты и скачут. С
# такими часами провал ничего не говорит о ядре, и итог — skip.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip clock: нет $BUN"; exit 0; }
source tools/env.sh
mkdir -p out
work=$(mktemp -d out/test-clock.XXXXXX)
keys=$(mktemp -d)
export HOST_PORT=${HOST_PORT:-19880} QMP_PORT=${QMP_PORT:-19884} FIRMWARE=${FIRMWARE:-bios}
vm=
log=
mocks=()
stop() {
    [[ -n $vm ]] || return 0
    kill -9 "$vm" 2>/dev/null || true
    wait "$vm" 2>/dev/null || true
    vm=
}
cleanup() {
    stop
    for p in "${mocks[@]}"; do kill "$p" 2>/dev/null || true; done
    rm -f "${keys:?}"/{host_ed25519,client}{,.pub} "${keys:?}/authorized_keys"
    rmdir "${keys:?}"
}
trap cleanup EXIT
fail() {
    if [[ -s $work/uneven ]]; then
        echo "skip clock: часы хоста идут неровно ($(head -1 "$work/uneven")); не проверено: $*, лог: $log"
        exit 0
    fi
    echo "FAIL clock: $*, лог: $log" >&2
    exit 1
}
# Пишет в файл участки по 5 с, где CLOCK_MONOTONIC разошлись с
# CLOCK_MONOTONIC_RAW больше чем на 10 мс (0,2 %; подстройка NTP — до 0,05 %).
watch_host_clock() {
    exec python3 -I - "$work/uneven" <<'EOT'
import sys, time
def gap():
    return time.clock_gettime(time.CLOCK_MONOTONIC) - time.clock_gettime(time.CLOCK_MONOTONIC_RAW)
last = gap()
while True:
    time.sleep(5)
    now = gap()
    if abs(now - last) > 0.010:
        with open(sys.argv[1], "a") as out:
            print(f"{(now - last) * 1000:+.0f} ms in 5 s", file=out)
    last = now
EOT
}
for key in host_ed25519 client; do ssh-keygen -q -t ed25519 -N '' -f "$keys/$key"; done
cp "$keys/client.pub" "$keys/authorized_keys"
mkdir -p "$work/config/ssh"
python3 -I tools/ssh-keys.py host-seed "$keys/host_ed25519" >"$work/config/ssh/host_ed25519"
rootfs=$(ROOTFS=$work/root BUN=$BUN tools/bun-rootfs.sh)
WSOS_TSC_SKEW_PPM=400 WSOS_SSH_DIR="$keys" OUT="$work/wsos.img" ROOTFS="$rootfs" \
    MANIFEST=manifests/clock.toml SECRETS="$work/config" tools/build.sh >"$work/build.log" 2>&1 ||
    { tail -30 "$work/build.log" >&2; exit 1; }
say() { # say СДВИГ СДВИГ СДВИГ — что отвечают серверы
    for i in 1 2 3; do echo "${!i}" >"$work/ntp$i.new"; mv "$work/ntp$i.new" "$work/ntp$i"; done
}
say 0 0 0
watch_host_clock &
mocks+=($!)
sleep 11
if [[ -s $work/uneven ]]; then
    fail "проверка не начата"
fi
for i in 1 2 3; do
    python3 -I tools/ntp-mock.py "1990$i" "$work/ntp$i" "$work/reference" >"$work/ntp$i.log" 2>&1 &
    mocks+=($!)
done

boot() { # boot ИМЯ СДВИГ_CMOS_С
    log=$work/$1.log
    MACHINE=q35 MEMORY=2G CPU=max APP_PORT=3000 IMG="$work/wsos.img" DISK= RELEASE_DISK= DATA_DISK= \
        tools/qemu.sh -rtc "base=$(date -u -d "@$(($(date +%s) + $2))" +%Y-%m-%dT%H:%M:%S),clock=host" \
        </dev/null >"$log" 2>&1 &
    vm=$!
    marker 'clock app listening'
}
marker() { # marker СТРОКА [СЕКУНД]
    for ((i = 0; i < ${2:-120} * 5; i++)); do
        grep -aqE -- "$1" "$log" 2>/dev/null && return
        kill -0 "$vm" 2>/dev/null || break
        sleep .2
    done
    fail "нет строки '$1'"
}
console() {
    timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes \
        -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
# off — часы программы минус эталон, мс; back — наибольший шаг назад, мс.
look() {
    local got
    got=$(python3 -I tools/ntp-mock.py look "http://127.0.0.1:$((HOST_PORT + 2))/" "$work/reference") ||
        fail "программа не отвечает"
    read -r off _ back _ <<<"$got"
}
near() { ((off >= -$1 && off <= $1)); }
settle() { # settle МС СЕКУНД — дождаться |off| не больше
    for ((s = 0; s < $2; s++)); do
        look
        near "$1" && return
        sleep 1
    done
    fail "через $2 с часы расходятся на $off мс"
}

boot behind -3600
marker 'clock stepped by 3[56][0-9]{5} ms' 60
# Частота по PIT здесь ошибается на проценты: сходится с третьей сверки.
settle 30 240
marker 'time: 10.0.2.2:1990[123]: clock is' 5
sleep 150
look
near 30 || fail "через 150 с часы расходятся на $off мс"
((back == 0)) || fail "время шло назад на $back мс"
ppm=$(console time | sed -n 's/^TSC frequency correction: \([+-][0-9]*\) ppm/\1/p')
# Сколько именно, неизвестно: PIT QEMU ходит по часам хоста, а они гуляют.
((ppm <= -100 || ppm >= 100)) || fail "поправка частоты $ppm ppm, TSC искажён на 400"
[[ $(console metrics | awk '$1 == "time_offset_ms" { print $2 }') -le 30 ]] || fail "метрика time_offset_ms"
echo "ok   CMOS на час позади, частота TSC неверна: расхождение $off мс, поправка $ppm ppm, назад не шло"

say 0 3600 0
syncs=$(console metrics | awk '$1 == "time_syncs" { print $2 }')
for ((i = 0; i < 300; i++)); do
    (($(console metrics | awk '$1 == "time_syncs" { print $2 }') > syncs)) && break
    sleep 1
done
((i < 300)) || fail "нет сверки за 300 с"
look
near 50 || fail "поверил одному серверу: $off мс"
echo "ok   один сервер из трёх врёт на час: расхождение $off мс"

say off off off
python3 tools/qmp.py "127.0.0.1:$QMP_PORT" stop >/dev/null
sleep 25
python3 tools/qmp.py "127.0.0.1:$QMP_PORT" cont >/dev/null
look
((off < -20000)) || fail "пауза не видна: $off мс"
marker 'the machine was paused' 130
marker 'time from the RTC' 60
settle 2500 10
((back == 0)) || fail "после паузы время шло назад на $back мс"
echo "ok   пауза 25 с без серверов: часы догнали по RTC, расхождение $off мс"
say 7200 7200 7200
marker 'RTC does not agree: ignored' 120
look
near 4000 || fail "поверил скачку на 2 часа: $off мс"
say 0 0 0
settle 50 200
echo "ok   все серверы соврали на 2 часа — RTC не согласен, не поверил; потом сошлось: $off мс"
stop

boot ahead 6
marker 'time: 10.0.2.2:1990[123]: clock is [3-8][0-9]{3} ms ahead' 60
look
((off > 2000)) || fail "часы прыгнули назад: $off мс"
settle 60 300
((back == 0)) || fail "время шло назад на $back мс"
grep -aq 'clock stepped' "$log" && fail "шаг там, где хватает замедления"
echo "ok   CMOS на 6 с впереди: сошлось до $off мс, назад не шло"
stop

say 0 0 0
QEMU_REBOOT=1 boot persist -3600
marker 'clock stepped by 3[56][0-9]{5} ms' 60
settle 100 240
marker 'time: RTC set to .*drifted; it was 3[56][0-9]{5} ms behind' 150
say off off off
console reboot >/dev/null 2>&1 || true
boots() { # boots N — дождаться N-й загрузки в этом логе
    for ((i = 0; i < 600; i++)); do
        (($(grep -ac 'clock app listening' "$log") >= $1)) && return
        kill -0 "$vm" 2>/dev/null || fail "QEMU завершился при перезагрузке"
        sleep .2
    done
    fail "нет загрузки $1"
}
boots 2
look
near 1500 || fail "после перезагрузки без серверов часы расходятся на $off мс (RTC не записан?)"
grep -aq 'clock stepped' <(awk '/clock app listening/{n++} n>=2' "$log") && fail "после перезагрузки шаг: RTC неверен"
echo "ok   CMOS на час позади: после сверки RTC записан, после перезагрузки без серверов расхождение $off мс"

say 0 0 0
for ((i = 0; i < 90; i++)); do
    console time | grep -q '^synced with' && break
    sleep 1
done
((i < 90)) || fail "нет сверки после перезагрузки"
settle 100 120
say off off off
python3 tools/qmp.py "127.0.0.1:$QMP_PORT" stop >/dev/null
sleep 25
python3 tools/qmp.py "127.0.0.1:$QMP_PORT" cont >/dev/null
console reboot >/dev/null 2>&1 || true
boots 3
grep -aq 'the machine was paused, RTC is left as it is' "$log" || fail "остановка после паузы не заметила её"
look
near 1500 || fail "остановка сразу после паузы испортила RTC: $off мс"
echo "ok   пауза и сразу перезагрузка: RTC не тронут, расхождение $off мс"
stop

say off off off
boot alone 0
sleep 130
look
near 4000 || fail "без серверов: $off мс"
console time | grep -q 'follows the RTC' || fail "time без серверов: $(console time)"
(($(console metrics | awk '$1 == "time_sync_failures" { print $2 }') > 0)) || fail "метрика time_sync_failures"
echo "ok   серверов нет: время по RTC, расхождение $off мс"

grep -aq "EXCEPTION\|panicked" "$work"/*.log && fail "ошибка в логе ядра"
true
