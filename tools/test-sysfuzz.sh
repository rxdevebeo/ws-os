#!/usr/bin/env bash
# Фаззер системных вызовов (userland/src/bin/sysfuzz.rs) в QEMU: случайные
# вызовы со случайными и структурированными аргументами (пути, iovec, msghdr,
# sockaddr, ioctl, mmap) DURATION секунд (по умолчанию 120). Ночью — в
# матрице tools/fuzz.sh nightly (цель syscalls).
# После каждого вызова, меняющего память, ядро сверяет таблицы страниц со
# списком областей (фича vm-audit, kernel/src/user/vm_audit.rs).
# Ядро не должно паниковать; программа может падать — ядро её перезапускает.
# В конце сервер должен отвечать на /healthz.
# SYSFUZZ_THREADS=4 SMP=4 — то же четырьмя потоками на четырёх ядрах с общими
# дескрипторами и памятью.
# WSOS_ALLOC_FAULTS=N — примерно каждый N-й запрос памяти (кадр или куча) ядро
# отклоняет: проверка путей, где память кончилась посреди вызова.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
cargo build -q -p wsos-userland --target x86_64-unknown-none --release --target-dir "$WSOS_TARGET_DIR"
bin=$WSOS_TARGET_DIR/x86_64-unknown-none/release
source tools/qemu-server.sh
duration=${DURATION:-120}

export FEATURES=user-init,vm-audit WSOS_USER_INIT=$bin/sysfuzz WSOS_USER_INIT_NAME=sysfuzz WSOS_RESTART=1
start_server sysfuzz
for ((i = 0; i < duration; i++)); do
    grep -q "EXCEPTION\|panicked\|panic:" "$log" && fail "ядро остановлено: $(grep -a -m1 'EXCEPTION\|panicked\|panic:' "$log")"
    kill -0 $qemu 2>/dev/null || fail "QEMU завершился"
    sleep 1
done
curl --silent --fail --max-time 10 "$url/healthz" >/dev/null || fail "/healthz после фаззинга"
runs=$(grep -a -c "sysfuzz\[[0-9]*\]: started" "$log")
calls=$(grep -a -o "sysfuzz\[[0-9]*\]: sysfuzz: [0-9]* calls" "$log" | awk '{print $3}' | sort -n | tail -1) || true
total=$(metric user_syscalls)
audits=$(metric vm_audits)
((audits > 0)) || fail "таблицы страниц не сверялись"
shaped=$(grep -a -o "structured [0-9]* (succeeded [0-9]*)" "$log" | tail -1) || true
echo "ok   sysfuzz: $duration с, запусков $runs, системных вызовов $total (наибольший запуск — ${calls:-0}; ${shaped:-structured 0}), сверок таблиц страниц $audits, отказов в памяти $(metric alloc_faults), ядро живо"
grep -a "stuck for 1 s" "$log" | head -3 || true
{ grep -a -o "sysfuzz\[[0-9]*\]: killed[^,]*" "$log" | sed 's/.*killed/killed/' | sort | uniq -c | sort -rn | head -5 ; } || true
