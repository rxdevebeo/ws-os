#!/usr/bin/env bash
# Этап 5: Bun на WS-OS в QEMU. По умолчанию — сборка под musl с библиотеками
# Alpine (tools/fetch-musl.sh), LIBC=glibc — сборка под glibc с библиотеками
# этой Linux-системы (~/.cache/wsos/bun/bun-linux-x64/bun). Bun не хранится в
# репозитории; без него тест пропускается.
#   bun --version; bun -e 'console.log(6*7)'; userland/js/test.js (таймеры,
#   JSON, crypto, файлы, JIT).
# QEMU: 2 ГиБ памяти, -cpu max (сборке Bun нужен AVX2).
set -euo pipefail
cd "$(dirname "$0")/.."
export LIBC=${LIBC:-musl}
if [[ $LIBC == musl ]]; then
    BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
else
    BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun/bun-linux-x64/bun}
fi
if [[ ! -x $BUN ]]; then
    echo "skip bun: нет $BUN"
    exit 0
fi
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)

source tools/qemu-server.sh
export ROOTFS=$rootfs MEMORY=2G CPU=max TIMEOUT=300
wait_log() {
    for ((i = 0; i < $2; i++)); do
        grep -q "$1" "$log" && return 0
        sleep 1
    done
    return 1
}
# run_bun <имя> <команда> — запускает команду как init и ждёт выхода Bun.
run_bun() {
    WSOS_INIT=$2 start_server "bun-$1"
    # Последняя строка выхода процесса: после неё в логе есть и код, и частые вызовы.
    wait_log "bun\[[0-9]*\]: kernel heap: .* at exit" 300 || fail "bun $1 не завершился: $(grep -a 'bun\[' "$log" | tail -3)"
}

# ONLY=serve или ONLY=gc — только эта проверка (при отладке).
if [[ -z ${ONLY:-} ]]; then
run_bun version "/bin/bun --version"
# Строки лога COM1 кончаются на \r\n.
version=$(tr -d '\r' <"$log" | grep -a -o "bun\[[0-9]*\]: [0-9][0-9.]*$" | head -1 | cut -d' ' -f2) || true
[[ -n $version ]] || fail "bun --version: $(grep -a 'bun\[' "$log" | tail -2)"
grep -q "bun\[[0-9]*\]: exited with code 0" "$log" || fail "bun --version: код выхода"
kill $qemu; wait $qemu 2>/dev/null || true

run_bun eval "/bin/bun -e console.log(6*7)"
tr -d '\r' <"$log" | grep -a "bun\[[0-9]*\]: 42$" >/dev/null || fail "bun -e: $(grep -a 'bun\[' "$log" | tail -3)"
kill $qemu; wait $qemu 2>/dev/null || true

run_bun script "/bin/bun /app/test.js"
grep -q "bun\[[0-9]*\]: FAIL" "$log" && fail "bun test.js: $(grep -a 'bun\[[0-9]*\]: FAIL' "$log" | head -3)"
grep -q "bun\[[0-9]*\]: bun test done" "$log" || fail "bun test.js: $(grep -a 'bun\[' "$log" | tail -4)"
checks=$(grep -c "bun\[[0-9]*\]: ok " "$log" || true)
kill $qemu; wait $qemu 2>/dev/null || true
fi

# Исходящие соединения и DNS (userland/js/net.js): HTTP-сервер на хосте
# (из гостя — 10.0.2.2), DNS — сервер user-сети QEMU (10.0.2.3, из DHCP).
if [[ -z ${ONLY:-} || $ONLY == net ]]; then
www=$(mktemp -d)
printf 'hello from the host\n' >"$www/hello.txt"
head -c 1048576 /dev/urandom >"$www/big.bin"
netport=$((HOST_PORT + 7))
python3 -I -m http.server "$netport" --bind 127.0.0.1 --directory "$www" >/dev/null 2>&1 &
httpd=$!
online=offline
curl -s -o /dev/null --max-time 5 http://example.com/ && online=online
run_bun net "/bin/bun /app/net.js $netport $online"
kill $httpd 2>/dev/null || true; rm -rf "$www"
grep -q "bun\[[0-9]*\]: net test done" "$log" || fail "bun net.js: $(tr -d '\r' <"$log" | grep -a 'bun\[[0-9]*\]: FAIL\|net test' | head -4)"
net_checks=$(grep -c "bun\[[0-9]*\]: ok " "$log" || true)
echo "ok   bun net: $net_checks проверок ($online): fetch с хоста, 1 МиБ, 4 параллельно, ECONNREFUSED, DNS, петля 127.0.0.1$( [[ $online == online ]] && echo ", fetch по имени")"
kill $qemu; wait $qemu 2>/dev/null || true
[[ ${ONLY:-} == net ]] && exit 0
fi

# Отдача файлов без копирования (userland/js/files.js): sendfile,
# copy_file_range, MAP_SHARED, файл больше кучи ядра.
if [[ -z ${ONLY:-} || $ONLY == files ]]; then
run_bun files "/bin/bun /app/files.js"
grep -q "bun\[[0-9]*\]: files test done" "$log" || fail "bun files.js: $(tr -d '\r' <"$log" | grep -a 'bun\[[0-9]*\]: FAIL\|files test\|unsupported' | head -4)"
# Ответы Bun.file идут через sendfile (40): он среди самых частых вызовов.
tr -d '\r' <"$log" | grep -a "most frequent syscalls" | grep " 40x" >/dev/null || fail "bun files.js: sendfile (40) не вызывался"
files_checks=$(grep -c "bun\[[0-9]*\]: ok " "$log" || true)
echo "ok   bun files: $files_checks проверок: sendfile, copy_file_range, MAP_SHARED, файл 40 МиБ, /etc/passwd"
kill $qemu; wait $qemu 2>/dev/null || true
[[ ${ONLY:-} == files ]] && exit 0
fi

# Сборщик мусора под нагрузкой (userland/js/gc-stress.js): большая куча,
# полные сборки, сервер с параллельными запросами, выделяющими память.
if [[ -z ${ONLY:-} || $ONLY == gc ]]; then
APP_PORT=3000 WSOS_INIT="/bin/bun /app/gc-stress.js" start_server bun-gc
wait_log "gc serve listening\|bun\[[0-9]*\]: exited" 600
grep -q "gc serve listening" "$log" || fail "gc-stress: $(tr -d '\r' <"$log" | grep -a 'bun\[\|EXCEPTION' | tail -6)"
app=http://127.0.0.1:$((HOST_PORT + 2))
gc_errors=0
for ((round = 0; round < 25; round++)); do
    for i in 1 2 3 4 5 6 7 8; do curl -sS --max-time 60 -o /dev/null "$app/alloc" || echo ERR & done >>"$log.curl" 2>&1
    wait $(jobs -p | grep -v "^$qemu$") 2>/dev/null || true
done
gc_errors=$(grep -c ERR "$log.curl" 2>/dev/null || true); rm -f "$log.curl"
curl -sS --max-time 60 "$app/stop" >/dev/null || fail "gc-stress: /stop не ответил (сервер завис?)"
wait_log "bun\[[0-9]*\]: exited" 120 || fail "gc-stress не завершился"
grep -q "gc phase 3 ok" "$log" || fail "gc-stress: $(grep -a 'bun\[' "$log" | tail -4)"
grep -q "gc phase 2b ok" "$log" || fail "gc-stress: Workers: $(tr -d '\r' <"$log" | grep -a 'bun\[' | tail -4)"
gc_summary="$(tr -d '\r' <"$log" | grep -a -o "gc phase 2b ok: .*"); $(tr -d '\r' <"$log" | grep -a -o "gc phase 3 ok: .*")"
((gc_errors == 0)) || fail "gc-stress: $gc_errors ошибок запросов"
echo "ok   bun gc: $(tr -d '\r' <"$log" | grep -a -o 'gc phase 1 ok: .*'); $gc_summary"
kill $qemu; wait $qemu 2>/dev/null || true
[[ ${ONLY:-} == gc ]] && exit 0
fi

# Bun.serve: порт 3000 гостя проброшен на HOST_PORT+2 хоста.
APP_PORT=3000 WSOS_INIT="/bin/bun /app/serve.js" start_server bun-serve
wait_log "serve listening" 300 || fail "Bun.serve не запустился: $(grep -a 'bun\[\|user' "$log" | tail -4)"
app=http://127.0.0.1:$((HOST_PORT + 2))
body=$(curl -sS --max-time 20 "$app/") || fail "GET /: curl $?"
[[ $body == "Hello from Bun on WS-OS! #1" ]] || fail "GET /: '$body'"
body=$(curl -sS --max-time 20 -A wsos-test "$app/json") || fail "GET /json"
[[ $body == *'"ua":"wsos-test"'* ]] || fail "GET /json: '$body'"
body=$(curl -sS --max-time 20 --data-binary 'ping' "$app/echo") || fail "POST /echo"
[[ $body == "echo:ping" ]] || fail "POST /echo: '$body'"
size=$(curl -sS --max-time 60 -o /dev/null -w '%{size_download}' "$app/big") || fail "GET /big"
[[ $size == 1048576 ]] || fail "GET /big: $size байт"
# Несколько запросов в одном соединении (keep-alive) и параллельные соединения.
codes=$(curl -sS --max-time 30 -o /dev/null -o /dev/null -o /dev/null -w '%{http_code}\n' "$app/" "$app/" "$app/" | sort -u | tr -d '\n')
[[ $codes == 200 ]] || fail "keep-alive: $codes"
for i in 1 2 3 4 5 6 7 8; do curl -sS --max-time 30 -o /dev/null "$app/" & done
wait_jobs=0
for job in $(jobs -p); do [[ $job == "$qemu" ]] && continue; wait "$job" || wait_jobs=$((wait_jobs + 1)); done
((wait_jobs == 0)) || fail "параллельные запросы: $wait_jobs ошибок"
# Много соединений подряд: сокеты соединений освобождаются (иначе кончится память пула).
start=$(date +%s%N)
for ((i = 0; i < 200; i++)); do
    curl -sS --max-time 10 -o /dev/null "$app/" || fail "соединение $i из 200"
done
rps=$((200 * 1000000000 / ($(date +%s%N) - start)))
curl -sS --max-time 20 "$app/stop" >/dev/null || fail "GET /stop"
wait_log "bun\[[0-9]*\]: exited" 60 || fail "bun serve не завершился"
served=$(tr -d '\r' <"$log" | grep -a -o "serve stopped after [0-9]*" | grep -o "[0-9]*$")
unsupported=$(grep -a -o "unsupported syscall [0-9]*" out/test-bun-*.log | cut -d: -f2- | sort -u | tr '\n' ' ' || true)
if grep -q "EXCEPTION\|panic" out/test-bun-*.log; then fail "ошибка в логе ядра"; fi
kill $qemu; wait $qemu 2>/dev/null || true

# Два процесса одновременно: spin (цикл без системных вызовов, встроен в
# ядро) и Bun.serve из rootfs. Bun отвечает, spin продолжает крутиться.
if [[ -z ${ONLY:-} || ${ONLY:-} == two ]]; then
source tools/env.sh
cargo build -q -p wsos-userland --target x86_64-unknown-none --release --target-dir "$WSOS_TARGET_DIR"
FEATURES=user-init WSOS_USER_INIT=$WSOS_TARGET_DIR/x86_64-unknown-none/release/spin WSOS_USER_INIT_NAME=spin \
    APP_PORT=3000 WSOS_INIT="/bin/bun /app/serve.js" start_server bun-two
wait_log "serve listening" 300 || fail "Bun.serve рядом со spin не запустился: $(grep -a 'bun\[\|user' "$log" | tail -4)"
grep -q "spin\[[0-9]*\]: spin start" "$log" || fail "spin не запустилась"
ticks_before=$(grep -a -c "spin\[[0-9]*\]: spin tick" "$log" || true)
start=$(date +%s%N)
for ((i = 0; i < 20; i++)); do
    curl -sS --max-time 20 -o /dev/null "$app/" || fail "Bun рядом со spin: запрос $i"
done
two_ms=$((($(date +%s%N) - start) / 20000000))
sleep 3
ticks_after=$(grep -a -c "spin\[[0-9]*\]: spin tick" "$log" || true)
((ticks_after > ticks_before)) || fail "spin остановилась, пока Bun отвечал ($ticks_before → $ticks_after)"
procs=$(metric user_processes)
# Третий — HTTP самой WS-OS.
((procs == 3)) || fail "процессов $procs, а не 3"
kill $qemu; wait $qemu 2>/dev/null || true
two="; два процесса (spin и Bun.serve): 20 запросов по ~$two_ms мс, spin крутится"
fi

echo "ok   bun ${version:-?} ($LIBC): --version, -e (42), test.js (${checks:-?} проверок), Bun.serve ($served запросов, ~$rps соединений/с в TCG)${two:-}${unsupported:+; неподдержанные вызовы: $unsupported}"
