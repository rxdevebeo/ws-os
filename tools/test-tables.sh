#!/usr/bin/env bash
# Таблицы ядра у предела (FAILURES Я1, CRITIQUE К3) в QEMU: детектор
# взаимной блокировки перезагружает машину, если лок держат дольше 2 с, а
# сторож — если круг исполнителя CPU 0 дольше 45 с. Атакующий, умеющий
# растянуть критическую секцию или круг, получает перезагрузку без единой
# ошибки разбора. Здесь всё, что растёт от действий снаружи и от вызовов
# программы, доводится до предела:
#   - решения по адресам (4096, консоль — как от потока атакующих адресов),
#     затем новые соединения и чтение списка;
#   - программа userland/c/tables.c: дескрипторы, созданные файлы, области
#     памяти, блокировки диапазонов — и поиск по ним;
# и запас сверяется по метрикам (локи — с `locks reset` после загрузки): lock_hold_us_max — меньше 10% порога
# детектора (200 мс), loop_us_max — меньше 1 с (сторож — 45 с): круг держит
# и уборка файлов завершившейся программы. В QEMU
# без KVM всё в десятки раз медленнее железа: проходит здесь — на железе
# запас ещё больше.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
source tools/qemu-server.sh

keys=out/test-tables-ssh
rm -rf "$keys"
mkdir -p "$keys"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys

grootfs=$WSOS_TARGET_DIR/rootfs-tables
rm -rf "$grootfs"
mkdir -p "$grootfs/bin" "$grootfs/lib/x86_64-linux-gnu" "$grootfs/lib64" "$grootfs/tmp"
gcc -O2 -pthread -o "$grootfs/bin/tables" userland/c/tables.c
cp -L /lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 /lib/x86_64-linux-gnu/libc.so.6 "$grootfs/lib/x86_64-linux-gnu/"
ln -s /lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 "$grootfs/lib64/ld-linux-x86-64.so.2"
export ROOTFS=$grootfs MANIFEST=manifests/tables.toml MEMORY=1G TIMEOUT=300
start_server tables
trap 'rm -rf "$keys"; kill $qemu 2>/dev/null; wait $qemu 2>/dev/null || true' EXIT
ssh_opts=(-F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -i "$keys/client")
console() { timeout 120 ssh "${ssh_opts[@]}" wsos@127.0.0.1 "$@" </dev/null; }
wait_log() {
    for ((i = 0; i < $2; i++)); do
        grep -aq "$1" "$log" && return 0
        sleep 1
    done
    return 1
}

wait_log "tables waiting" 300 || fail "tables не запустилась: $(grep -a 'tables' "$log" | tail -3)"
console locks reset >/dev/null || fail "locks reset"
loop0=$(metric loop_us_max)
wait_log "tables\[.*\]: exited with code" 600 || fail "tables не завершилась: $(grep -a 'tables' "$log" | tail -3)"
grep -aq "tables done" "$log" || fail "tables: $(grep -a 'tables' "$log" | tail -3)"
grep -aq "tables locks: FAIL" "$log" && fail "блокировки не взяты: $(grep -a 'tables locks' "$log")"
locks=$(grep -ao 'tables locks: [0-9]*' "$log" | awk '{ print $3 }')
fds=$(grep -ao 'tables fds: [0-9]*' "$log" | awk '{ print $3 }')
((fds > 4000 && fds < 4096)) || fail "дескрипторов $fds, ждали предел манифеста (4096)"
vmas=$(grep -ao 'tables vmas: [0-9]*' "$log" | awk '{ print $3 }')
((vmas >= 1000)) || fail "областей памяти $vmas: $(grep -a 'tables vmas' "$log")"
# Какой предел сработал, говорит лог (kernel/src/user/exhausted.rs).
for what in "fds is used up: 4096 of 4096 (EMFILE)" "the number of files in /tmp is used up: 4[0-9]* of 4096 (ENOSPC)" \
    "the number of memory areas is used up: 163[0-9]* of 16384 (ENOMEM)" "the number of file locks is used up: .* (ENOLCK)" \
    "memory_mib is used up: .* 1048576 more asked for (ENOMEM)" "\(threads\|kernel_heap_kib\) is used up: .* (EAGAIN)"; do
    grep -aq "tables\[[0-9]*\]: $what" "$log" || fail "в логе нет «$what»: $(grep -a 'is used up\|no room for' "$log" | tail -6)"
done
((locks >= 1000)) || fail "блокировок $locks, ждали предел процесса (1024)"
echo "ok   программа у пределов: $(grep -ao 'tables [a-z ]*: [0-9]*, [0-9]* ms' "$log" | sed 's/^tables //' | paste -sd ';' | sed 's/;/; /g')"

# 4096 решений одной сессией консоли (строки — со stdin).
start=$(date +%s)
for ((i = 0; i < 4200; i++)); do echo "ban 10.$((i / 65536 % 256)).$((i / 256 % 256)).$((i % 256)) 3600 soft"; done |
    timeout 600 ssh -T "${ssh_opts[@]}" wsos@127.0.0.1 >/dev/null 2>&1 || true
bans=$(console bans | grep -c '^ban 10\.' || true)
((bans >= 4000)) || fail "решений по адресам $bans, ждали около 4096"
for ((i = 0; i < 50; i++)); do curl --silent --output /dev/null --max-time 10 "$url/healthz" || true; done
console bans >/dev/null
echo "ok   решений по адресам: $bans за $(($(date +%s) - start)) с, соединения и список после них"

hold=$(metric lock_hold_us_max)
wait=$(metric lock_wait_us_max)
loop=$(metric loop_us_max)
top=$(console locks | sed -n '2,4p' | awk '{ printf "%s %s us; ", $1, $NF }')
((hold < 200000)) || fail "лок держали $hold мкс (порог детектора 2 с): $top"
((loop < 1000000)) || fail "круг исполнителя $loop мкс, ждали меньше 1 с (сторож 45 с)"
echo "ok   после загрузки: lock_hold_us_max $hold, lock_wait_us_max $wait мкс; loop_us_max $loop мкс (при загрузке $loop0); дольше всех: $top"
grep -aq "EXCEPTION\|panicked\|^\[ *[0-9]*\] watchdog:" "$log" && fail "ошибка в логе ядра"
echo "ok   tables"
