#!/usr/bin/env bash
# Счёт сканеров по суткам (kernel/src/scans.rs) переживает остановку машины,
# QEMU с томом данных; признак — чужое имя в Host:
#   1. после штатной перезагрузки день продолжается, прежний адрес второй раз
#      не считается;
#   2. после обрыва питания — всё, что старше периода записи;
#   3. сутки, которые кончились, пока машина стояла, — в логе один раз и в
#      списке прошедших, новые начинаются с нуля; список переживает и
#      следующую перезагрузку.
# Дату задаёт RTC, серверов времени нет. FEATURES=short-trial — запись раз в
# 5 с вместо 5 минут.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
source tools/log.sh
mkdir -p out
work=$(mktemp -d out/test-scanners-saved.XXXXXX)
keys=$(mktemp -d)
export HOST_PORT=${HOST_PORT:-19960} FIRMWARE=${FIRMWARE:-bios}
vm=
log=
stop() {
    [[ -n $vm ]] || return 0
    kill -9 "$vm" 2>/dev/null || true
    wait "$vm" 2>/dev/null || true
    vm=
}
cleanup() {
    stop
    rm -f "${keys:?}"/{host_ed25519,client}{,.pub} "${keys:?}/authorized_keys"
    rmdir "${keys:?}"
}
trap cleanup EXIT
fail() {
    echo "FAIL scanners-saved: $*, лог: $log" >&2
    exit 1
}
for key in host_ed25519 client; do ssh-keygen -q -t ed25519 -N '' -f "$keys/$key"; done
cp "$keys/client.pub" "$keys/authorized_keys"
rootfs=$work/root
mkdir -p "$rootfs/bin"
gcc -Wall -Wextra -Werror -static -O2 userland/c/log-fixture.c -o "$rootfs/bin/log-fixture"
cat >"$work/wsos.toml" <<'TOML'
volume = true
ntp = []

[program.app]
command = ["/bin/log-fixture"]
profile = "unrestricted"
port = 3000

[server.site]
server_name = ["site.test"]
proxy_pass = "app"
TOML
WSOS_SSH_DIR="$keys" OUT="$work/wsos.img" ROOTFS="$rootfs" MANIFEST="$work/wsos.toml" \
    FEATURES=short-trial tools/build.sh >"$work/build.log" 2>&1 ||
    { tail -30 "$work/build.log" >&2; exit 1; }
truncate -s 128M "$work/data.img"

console() {
    timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes \
        -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
boot() { # boot ИМЯ ВРЕМЯ
    log=$work/$1.log
    MACHINE=q35 MEMORY=256M APP_PORT=80 IMG="$work/wsos.img" DISK= RELEASE_DISK= RTC=$2 \
        DATA_DISK="$work/data.img" tools/qemu.sh </dev/null >"$log" 2>&1 &
    vm=$!
    for ((i = 0; i < 600; i++)); do
        grep -aq 'log app listening' "$log" && return
        kill -0 "$vm" 2>/dev/null || break
        sleep .2
    done
    fail "программа не запустилась"
}
leave() { # штатная перезагрузка: QEMU с -no-reboot выходит
    console reboot >/dev/null || true
    for ((i = 0; i < 300; i++)); do
        kill -0 "$vm" 2>/dev/null || break
        sleep .2
    done
    ((i < 300)) || fail "машина не перезагрузилась"
    wait "$vm" 2>/dev/null || true
    vm=
}
knock() { # knock ЧИСЛО — запросы с чужим именем
    local code
    for ((n = 0; n < $1; n++)); do
        code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 60 -H 'Host: other.test' "http://127.0.0.1:$((HOST_PORT + 2))/")
        [[ $code == 421 ]] || fail "чужое имя: ответ $code вместо 421"
    done
}
expect() { # expect ДАТА ЧИСЛО АДРЕСОВ [today] ЧТО — строка дня в `scanners`
    local text=
    for ((i = 0; i < 10; i++)); do
        text=$(console scanners) || true
        if grep -E "^$1 .*wrong host: $2 from $3 addresses,.* a program: 0$4\$" <<<"$text" >/dev/null; then
            echo "ok   $5"
            return
        fi
        sleep 1
    done
    fail "$5: нет «$1 … wrong host: $2 from $3»: $text"
}
today=' \(today, UTC\)'

boot first 2027-01-10T12:00:00
knock 3
expect 2027-01-10 3 1 "$today" "3 запроса с чужим именем посчитаны"
leave
boot second 2027-01-10T13:00:00
expect 2027-01-10 3 1 "$today" "после перезагрузки день продолжается"
knock 2
expect 2027-01-10 5 1 "$today" "прежний адрес второй раз не считается"
# Запись — раз в 5 с, опрос — раз в 5 с; эмуляция медленнее часов.
sleep 25
stop
boot third 2027-01-10T14:00:00
expect 2027-01-10 5 1 "$today" "после обрыва питания счёт цел"
leave
boot fourth 2027-01-11T09:00:00
expect 2027-01-10 5 1 "" "кончившиеся сутки — в списке прошедших"
expect 2027-01-11 0 0 "$today" "новые сутки — с нуля"
knock 1
leave
boot fifth 2027-01-11T10:00:00
expect 2027-01-10 5 1 "" "список прошедших суток пережил перезагрузку"
expect 2027-01-11 1 1 "$today" "новые сутки продолжаются"
n=$(console log 2000 | grep -c 'scans: 2027-01-10: .*wrong host: 5 from 1 addresses' || true)
[[ $n == 1 ]] || fail "итог суток в логе $n раз вместо одного"
echo "ok   итог суток в логе — один раз"
if ! log_lacks "EXCEPTION\|panic\|ERROR"; then fail "ошибка в логе ядра"; fi
