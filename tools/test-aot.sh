#!/usr/bin/env bash
# Java (GraalVM native-image, tools/java/app.sh) и C# (NativeAOT,
# tools/dotnet/app.sh) на WS-OS в QEMU под профилем native
# (manifests/aot.toml), два ядра, обе под печатью:
#   - журнал заметок с fsync (Java) и SQLite (C#) на /db, файл в /tmp,
#     таймер, пул потоков, отказ в запуске программы; у C# — отказ в
#     исполняемой памяти;
#   - сброс машины: записи на месте, запись идёт.
# Вызовов вне профиля быть не должно. Нужен tools/fetch-native.sh (musl-gcc
# для GraalVM); без него тест пропускается. Первая сборка программ — минуты и
# около 1,5 ГБ загрузок (GraalVM, .NET SDK из Alpine).
set -euo pipefail
cd "$(dirname "$0")/.."
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
[[ -x $cache/dl-native/bin/musl-gcc ]] || { echo "skip aot: нет musl-gcc (tools/fetch-native.sh)"; exit 0; }
source tools/qemu-server.sh
mkdir -p out
rootfs=${ROOTFS:-$cache/rootfs-aot}
java=$(tools/java/app.sh)
dotnet=$(tools/dotnet/app.sh)
rm -rf "$rootfs"
mkdir -p "$rootfs/bin" "$rootfs/etc" "$rootfs/tmp"
cp "$java" "$dotnet" "$rootfs/bin/"
tools/zoneinfo.sh "$rootfs"
slow=1
[[ ${WSOS_QEMU_ACCEL:-auto} != tcg && -w /dev/kvm ]] || slow=6
disk=out/test-aot-db.img
export ROOTFS=$rootfs MANIFEST=manifests/aot.toml MEMORY=${MEMORY:-1G} SMP=${SMP:-2} CPU=max \
    TIMEOUT=$((300 * slow)) APP_PORT=3000 FILES_DISK=$disk MACHINE=q35 WSOS_RESTART=1
java_url=http://127.0.0.1:$((HOST_PORT + 2))
dotnet_url=http://127.0.0.1:$((HOST_PORT + 5))
said() { tr -d '\r' <"$log" | grep -a "$1" | tail -"${2:-6}"; }
get() { curl -sS --fail-with-body --max-time $((30 * slow)) "$@"; }
wait_http() { # АДРЕС ПРОГРАММА
    for ((i = 0; i < 120 * slow; i++)); do
        curl -sf -o /dev/null --max-time 10 "$1" && return 0
        ! grep -aq "outside profile" "$log" || break
        sleep 1
    done
    fail "$2 не отвечает: $(said "$2" 8)"
}
wait_sealed() {
    for ((i = 0; i < 30 * slow; i++)); do
        ! grep -aq "$1\[[0-9]*\]: listening: sealed" "$log" || return 0
        sleep 1
    done
    fail "$1 не запечатан: $(said "$1" 4)"
}
clean_log() {
    ! tr -d '\r' <"$log" | grep -a "outside profile\|exited with code\|killed\|fork) is not supported\|EXCEPTION\|panic" | head -5 | grep . ||
        fail "в логе: вызов вне профиля, падение программы или ошибка ядра"
    local denied
    denied=$(metric user_syscall_denied)
    [[ $denied == 0 ]] || fail "user_syscall_denied = $denied"
}
notes() { get "$1/notes" | python3 -I -c 'import json, sys; n = json.load(sys.stdin); print(len(n), n[0]["text"])'; }
boot() {
    start_server aot "$@"
    wait_http "$java_url/healthz" java
    wait_sealed java
    qmp human-monitor-command "{\"command-line\": \"hostfwd_add n0 tcp:127.0.0.1:$((HOST_PORT + 5))-10.0.2.15:3001\"}" >/dev/null
    wait_http "$dotnet_url/healthz" dotnet
    wait_sealed dotnet
}
# check ИМЯ АДРЕС — те же запросы, что в tools/aot-trace.sh.
check() {
    local name=$1 app=$2 quiet
    for i in $(seq 20); do get -o /dev/null -d "заметка $i" "$app/notes" || fail "$name: запись $i: $(said "$name")"; done
    [[ $(notes "$app") == "20 заметка 20" ]] || fail "$name: чтение: $(notes "$app")"
    [[ $(get "$app/file?size=3000000") == 3000000 ]] || fail "$name: файл в /tmp"
    [[ $(get "$app/sleep?ms=200") == slept ]] || fail "$name: таймер"
    get -o /dev/null -Z "$app/cpu?[1-4]" || fail "$name: пул потоков"
    quiet=$(metric user_syscall_quiet)
    [[ $(get "$app/spawn") == refused ]] || fail "$name: запуск программы не отклонён"
    (($(metric user_syscall_quiet) > quiet)) || fail "$name: запуск программы: нет тихого ENOSYS"
    get -o /dev/null "$app/healthz" || fail "$name: сервис не пережил отказ"
    echo "ok   $name: 20 записей на /db, файл 3 МБ, таймер, пул потоков, запуск программы отклонён; под печатью"
}
rm -f "$disk"
truncate -s 1G "$disk"
boot

check java "$java_url"
check dotnet "$dotnet_url"
[[ $(get "$dotnet_url/exec") == denied ]] || fail "dotnet: исполняемая память разрешена"
echo "ok   dotnet: mmap с PROT_EXEC отклонён, сервис работает"
clean_log
kill -9 "$qemu"
wait "$qemu" 2>/dev/null || true
cp "$log" "$log.boot1"

boot out/test-aot.img
for app in "$java_url" "$dotnet_url"; do
    [[ $(notes "$app") == "20 заметка 20" ]] || fail "записи после сброса ($app): $(notes "$app")"
    get -o /dev/null -d "после сброса" "$app/notes" || fail "запись после сброса ($app)"
done
clean_log
echo "ok   aot: после сброса машины данные на месте, запись идёт; вне профиля 0, тихих ENOSYS $(metric user_syscall_quiet)"
kill "$qemu"
wait "$qemu" 2>/dev/null || true
