#!/usr/bin/env bash
# Паника на другом ядре, пока CPU 0 держит лок лога (сборка
# ap-panic-log-test): сообщение паники должно попасть в историю лога и в
# отчёт о сбое (serial::log_raw, crash::save_from_ap), а после загрузки —
# в строку о причине. Раньше первая строка шла только в UART, а NMI посреди
# записи в лог оставлял отчёт пустым.
# Затем взаимная блокировка с CPU 0 (ap-panic-pair-test): паникуют оба ядра
# почти разом, и второе сбрасывало машину раньше, чем первое писало отчёт.
#   ROUNDS=3 — сколько раз повторить сбой.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
source tools/log.sh
mkdir -p out
work=$(mktemp -d out/test-crash-ap.XXXXXX)
vm=
cleanup() {
    [[ -z $vm ]] || { kill "$vm" 2>/dev/null; wait "$vm" 2>/dev/null; } || true
    rm -rf -- "$work"
}
trap cleanup EXIT
fail() {
    cp "$log" out/test-crash-ap.log 2>/dev/null || true
    echo "FAIL crash-ap: $*, лог: out/test-crash-ap.log"
    exit 1
}
mkdir -p "$work/root/bin"
cat >"$work/manifest.toml" <<'EOT2'
volume = true

[program.worker]
command = ["/bin/worker"]
profile = "unrestricted"
restart = false
EOT2
# Работа для другого ядра: счёт с короткими паузами.
cat >"$work/worker.c" <<'EOT2'
#include <stdio.h>
#include <time.h>
int main(void) {
    struct timespec pause = {0, 1000000};
    volatile unsigned long n = 0;
    puts("worker: running");
    fflush(stdout);
    for (;;) {
        for (int i = 0; i < 100000; ++i)
            n += i;
        nanosleep(&pause, 0);
    }
}
EOT2
${CC:-cc} -O2 -static -o "$work/root/bin/worker" "$work/worker.c"
build() { # build ИМЯ ФИЧА
    FIRMWARE=bios FEATURES=$2 OUT=$work/$1.img ROOTFS=$work/root MANIFEST=$work/manifest.toml \
        tools/build.sh >"$work/build.log" 2>&1 || { tail -20 "$work/build.log"; exit 1; }
}
start() { # start ОБРАЗ
    log=$work/$1.log
    FIRMWARE=bios MACHINE=q35 SMP=2 DISK='' RELEASE_DISK='' IMG=$work/$1.img DATA_DISK=$work/data.img \
        NETDEV=user,id=n0 timeout 120 tools/qemu.sh </dev/null >"$log" 2>&1 &
    vm=$!
}
build broken-log ap-panic-log-test
build broken-pair ap-panic-pair-test
build plain ''
for kind in log pair; do
    said="ap-panic-test: deliberate kernel panic on CPU [1-9]"
    [[ $kind == log ]] || said="lock test pair [a-z]* is held too long"
    for ((round = 1; round <= ${ROUNDS:-3}; round++)); do
        rm -f "$work/data.img"
        truncate -s 160M "$work/data.img"
        start "broken-$kind"
        # Сброс машины завершает QEMU (-no-reboot).
        wait "$vm" || fail "$kind, сбой $round: машина не сброшена"
        vm=
        log_has "$said" || fail "$kind, сбой $round: паники не было"
        log_has "crash report saved on the data volume" || fail "$kind, сбой $round: отчёт не записан"
        ! grep -aq "kernel heap .* inside interrupt vector 0x2" "$log" || fail "$kind, сбой $round: отчёт пользуется кучей ядра"
        start plain
        for ((i = 0; i < 60; i++)); do
            grep -aq "the previous boot ended with a kernel failure" "$log" && break
            kill -0 "$vm" 2>/dev/null || break
            sleep 1
        done
        line=$(grep -a "the previous boot ended with a kernel failure" "$log") || fail "$kind, сбой $round: отчёта после загрузки нет"
        grep -q "panicked at.*$said" <<<"$line" || fail "$kind, сбой $round: причина не названа: $line"
        kill "$vm" 2>/dev/null || true
        wait "$vm" 2>/dev/null || true
        vm=
    done
    echo "ok   crash-ap, $kind: причина сбоя в отчёте, $((round - 1)) раз из $((round - 1))"
done
