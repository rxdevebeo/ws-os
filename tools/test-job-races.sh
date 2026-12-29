#!/usr/bin/env bash
# Задания и квота процессора в QEMU; подготовка файлов каждого задания длится
# 5 с (фича slow-job-test):
#   - два запуска одного задания сразу: выполняется один, второй — отказ;
#   - сеанс консоли закрыли, а задание идёт: второй запуск — отказ, пока оно не
#     кончится;
#   - короткие заходы потоков на других ядрах не дают программе больше квоты;
#   - задание с долгом процессора на много периодов вперёд завершается по
#     своему сроку, а не когда долг погашен;
#   - reboot застал задание в подготовке: оно не запускается;
#   - остановка просит идущую миграцию (before) закончить и ждёт её, а у убитой
#     программы — выхода.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
source tools/qemu-server.sh

mkdir -p out
work=$(mktemp -d out/test-job-races.XXXXXX)
keys=$(mktemp -d)
qemu=
cleanup() {
    [[ -z $qemu ]] || { kill "$qemu" 2>/dev/null || true; wait "$qemu" 2>/dev/null || true; }
    rm -rf "$keys"
}
trap cleanup EXIT
mkdir -p "$work/rootfs/bin"
for k in host_ed25519 client; do ssh-keygen -q -t ed25519 -N "" -C "wsos-test-$k" -f "$keys/$k"; done
cp "$keys/client.pub" "$keys/authorized_keys"
gcc -Wall -Wextra -Werror -static -O2 userland/c/job-races.c -o "$work/rootfs/bin/job-races" -pthread
cat >"$work/image.toml" <<'TOML'
[program.bounce]
command = ["/bin/job-races", "bounce"]
profile = "unrestricted"
threads = 12
cpu_percent = 10

[program.stubborn]
command = ["/bin/job-races", "stubborn"]
profile = "unrestricted"
memory_mib = 448
stop_timeout_s = 1

[program.waiting]
command = ["/bin/job-races", "bounce"]
profile = "unrestricted"

[job.migrate]
command = ["/bin/job-races", "migrate"]
profile = "unrestricted"
before = "waiting"
timeout_s = 3600

[job.quick]
command = ["/bin/job-races", "quick"]
profile = "unrestricted"
console = true

[job.long]
command = ["/bin/job-races", "long"]
profile = "unrestricted"
console = true

[job.debt]
command = ["/bin/job-races", "debt"]
profile = "unrestricted"
console = true
cpu_percent = 5
memory_mib = 256
timeout_s = 4
TOML
export WSOS_SSH_DIR=$keys ROOTFS=$work/rootfs MANIFEST=$work/image.toml MEMORY=2G SMP=${SMP:-3} TIMEOUT=300 \
    FEATURES=slow-job-test
img=$work/wsos.img
OUT=$img tools/build.sh >"$work/build.txt" 2>&1 || { tail -20 "$work/build.txt" >&2; exit 1; }
console() {
    timeout "${LIMIT:-90}" ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
count() { grep -ac "$1" "$log" || true; }
wait_count() { # ОБРАЗЕЦ СКОЛЬКО СЕКУНД
    for ((i = 0; i < $3 * 5; i++)); do
        (($(count "$1") >= $2)) && return 0
        sleep .2
    done
    return 1
}
start_server job-races "$img"
trap cleanup EXIT
for ((i = 0; i < 60; i++)); do console uptime >/dev/null 2>&1 && break; sleep 1; done

console run quick >"$work/a.txt" 2>&1 &
a=$!
console run quick >"$work/b.txt" 2>&1 &
b=$!
wait "$a" || true
wait "$b" || true
[[ $(grep -l "exit code 0" "$work"/[ab].txt | wc -l) == 1 ]] || fail "выполнился не один: $(cat "$work"/[ab].txt)"
[[ $(grep -l "already running" "$work"/[ab].txt | wc -l) == 1 ]] || fail "второму не отказано: $(cat "$work"/[ab].txt)"
# Ответ приходит раньше, чем строка доходит до COM1.
wait_count 'job quick: exited with code 0' 1 90 || fail "в логе нет конца quick"
[[ $(count 'quick: ran') == 1 ]] || fail "quick выполнен $(count 'quick: ran') раз"
echo "ok   два запуска сразу: выполнен один, второму отказано"

LIMIT=3 console run long >/dev/null 2>&1 || true # сеанс закрыт ещё в подготовке
out=$(console run long) && fail "второй long принят: $out"
grep -q "already running" <<<"$out" || fail "второй long: $out"
wait_count 'job long: exited with code 0' 1 60 || fail "long без сеанса не закончился"
out=$(console run quick) || fail "quick после long: $out"
echo "ok   закрытый сеанс: задание доработало, второй запуск получил отказ"

used() { console ps | awk 'index($0, "cpu bounce:") == 1 { for (i = 1; i < NF; i++) if ($i == "used") print $(i + 1) }'; }
u1=$(used) t1=$(date +%s%N)
sleep 15
u2=$(used) t2=$(date +%s%N)
share=$(((u2 - u1) * 100 * 1000000 / (t2 - t1)))
((share >= 3 && share <= 14)) || fail "bounce получил $share% ядра при квоте 10%"
echo "ok   короткие заходы на других ядрах: $share% ядра при квоте 10%"

s=$(date +%s)
out=$(console run debt) && fail "debt закончился сам: $out"
grep -q "exit code 137" <<<"$out" || fail "debt: $out"
took=$(($(date +%s) - s))
debt=$(console ps | grep -a '^cpu debt:' || true)
((took <= 14)) || fail "debt с долгом завершался $took с: $debt"
echo "ok   задание с долгом завершено по сроку за $took с вместе с подготовкой ($debt)"

wait_count 'job debt: exited with code' 1 90 || fail "в логе нет конца debt"
(($(count 'migrate: started') == 1 && $(count 'stubborn: ready') == 1)) || fail "миграция или программа не идут"
console run quick >/dev/null 2>&1 &
sleep 2
ran=$(count 'quick: ran')
console reboot >/dev/null 2>&1 || true
wait_count 'job quick: cannot start: .*stopping' 1 90 || fail "задание в подготовке не отменено: $(grep -a 'job quick\|stopped' "$log" | tail -5)"
wait_count 'programs stopped in' 1 90 || fail "остановка не закончилась"
[[ $(count 'quick: ran') == "$ran" ]] || fail "задание запущено во время остановки"
echo "ok   reboot: задание в подготовке не запущено"
place() { grep -an "$1" "$log" | tail -1 | cut -d: -f1; }
end=$(place 'programs stopped in')
for line in 'migrate: finished' 'job migrate: exited with code 0' 'stubborn\[[0-9]*\]: .*exited\|stubborn\[[0-9]*\]: killed'; do
    at=$(place "$line")
    [[ -n $at ]] && ((at < end)) || fail "остановка не дождалась: $line ($(grep -a 'migrate\|stubborn\|stopp' "$log" | tail -8))"
done
log_lacks "still stopping" || fail "остановка бросила ждать"
echo "ok   reboot: миграция закончила сама, убитая программа вышла раньше конца остановки"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
cp "$log" "$work/../test-job-races-boot.log"
rm -rf "$work"
echo "ok   job-races"
