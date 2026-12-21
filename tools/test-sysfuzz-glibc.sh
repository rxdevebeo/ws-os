#!/usr/bin/env bash
# Фаззер системных вызовов через glibc в QEMU (разбор атак 2026-12-15, п. 6):
# userland/c/sysfuzz.c — обычная программа Linux (ld-linux, libc) из rootfs по
# манифесту, вызывает реализованные ядром вызовы с полуслучайными аргументами
# по типам. Дополняет tools/test-sysfuzz.sh (userland/src/bin/sysfuzz.rs,
# no_std, с потоками): здесь — структуры в аргументах, отображения своей
# памяти и замер долгих вызовов, без потоков. Аргументы — враждебные адреса
# (NULL, верхняя половина, неканонические, граница пользовательской половины,
# сторожевые страницы), длины на границах, мусорные iovec, msghdr, sockaddr,
# управляющие данные.
# Находка — не ответ вызова, а ядро: исключение или паника в логе,
# перезагрузка (QEMU с -no-reboot выходит), круг исполнителя дольше 10%
# порога сторожа, лок дольше 10% порога детектора — или программа не
# дошла до конца.
#
#   SYSFUZZ_SECONDS  сколько вызывать (по умолчанию 300)
#   SYSFUZZ_SEED     начальное число (по умолчанию — случайное, в выводе;
#                    повтор — с ним же)
#   SYSFUZZ_VERBOSE_FROM  с этой итерации каждый вызов и результат — в лог
#                    (найти вызов, на котором встало ядро)
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
source tools/qemu-server.sh

keys=out/test-sysfuzz-glibc-ssh
rm -rf "$keys"
mkdir -p "$keys"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys

seconds=${SYSFUZZ_SECONDS:-300}
seed=${SYSFUZZ_SEED:-$(od -An -N8 -tx8 /dev/urandom | tr -d ' ')}
seed=0x${seed#0x}

grootfs=${XDG_CACHE_HOME:-$HOME/.cache}/wsos/rootfs-sysfuzz-glibc
rm -rf "$grootfs"
mkdir -p "$grootfs/bin" "$grootfs/lib/x86_64-linux-gnu" "$grootfs/lib64" "$grootfs/tmp"
gcc -O2 -o "$grootfs/bin/sysfuzz" userland/c/sysfuzz.c
cp -L /lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 /lib/x86_64-linux-gnu/libc.so.6 "$grootfs/lib/x86_64-linux-gnu/"
ln -s /lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 "$grootfs/lib64/ld-linux-x86-64.so.2"
manifest=out/test-sysfuzz-glibc.toml
verbose=${SYSFUZZ_VERBOSE_FROM:+, \"$SYSFUZZ_VERBOSE_FROM\"}
sed -e "s/\"SECONDS\"/\"$seconds\"/" -e "s/\"SEED\"/\"$seed\"$verbose/" manifests/sysfuzz-glibc.toml >"$manifest"
export ROOTFS=$grootfs MANIFEST=$manifest TIMEOUT=300
echo "     seed $seed, $seconds с"
# Таблицы страниц сверяются со списком областей после каждого вызова,
# меняющего память (kernel/src/user/vm_audit.rs).
export FEATURES=vm-audit
start_server sysfuzz-glibc
trap 'rm -rf "$keys"; kill $qemu 2>/dev/null; wait $qemu 2>/dev/null || true' EXIT
ssh_opts=(-F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -i "$keys/client")
console() { timeout 120 ssh "${ssh_opts[@]}" wsos@127.0.0.1 "$@" </dev/null; }

wait_log() {
    for ((i = 0; i < $2; i++)); do
        grep -aq "$1" "$log" && return 0
        kill -0 "$qemu" 2>/dev/null || return 1
        sleep 1
    done
    return 1
}
last() { grep -a "sysfuzz" "$log" | grep -av "sysfuzz call\|sysfuzz ret" | tail -3; }

wait_log "sysfuzz start" 120 || fail "sysfuzz не запустился: $(last)"
# Удержания при загрузке не в счёт (как в test-tables.sh).
console locks reset >/dev/null || fail "locks reset"
loop0=$(metric loop_us_max)
# Срок программы + запас: QEMU без KVM медленный, круг может стоять.
wait_log "sysfuzz\[.*\]: exited with code\|sysfuzz done" $((seconds + 300)) || true
kill -0 "$qemu" 2>/dev/null || fail "машина перезагрузилась (QEMU вышел), seed $seed$([[ -s $log.reset ]] && echo "; регистры: $log.reset"): $(last)"
grep -aq "EXCEPTION\|panicked\|^\[ *[0-9]*\] watchdog:" "$log" &&
    fail "ошибка ядра, seed $seed: $(grep -a "EXCEPTION\|panicked\|watchdog:" "$log" | head -3); последнее от программы: $(last)"
grep -aq "sysfuzz FINDING" "$log" && fail "находка, seed $seed: $(grep -a 'sysfuzz FINDING' "$log")"
grep -aq "sysfuzz done" "$log" || fail "программа не дошла до конца, seed $seed: $(last)"
wait_log "sysfuzz\[.*\]: exited with code 0" 30 || fail "код выхода, seed $seed: $(grep -a 'sysfuzz\[.*exited' "$log")"
done_line=$(grep -ao "sysfuzz done .*" "$log" | tail -1)
echo "ok   $done_line"

# Машина жива и отвечает, запас до порогов.
curl --silent --fail --max-time 10 "$url/healthz" >/dev/null || fail "после фаззера не отвечает /healthz"
hold=$(metric lock_hold_us_max)
loop=$(metric loop_us_max)
top=$(console locks | sed -n '2,4p' | awk '{ printf "%s %s us; ", $1, $NF }')
((hold < 200000)) || fail "лок держали $hold мкс (порог детектора 2 с), seed $seed: $top"
((loop < 4500000)) || fail "круг исполнителя $loop мкс (сторож 45 с), seed $seed"
echo "ok   после фаззера: /healthz, lock_hold_us_max $hold мкс, loop_us_max $loop мкс (при загрузке $loop0); дольше всех: $top"
grep -aq "EXCEPTION\|panicked\|^\[ *[0-9]*\] watchdog:" "$log" && fail "ошибка в логе ядра, seed $seed"
echo "ok   sysfuzz-glibc"
