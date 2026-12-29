#!/usr/bin/env bash
# Манифест образа (этап 7, manifests/test.toml) в QEMU:
#   - задание migrate выполняется до приложения; неуспех задания fail
#     (код 3) не даёт запустить программу broken;
#   - приложение в двух экземплярах (127.0.0.1:3000 и :3001), входная точка
#     распределяет запросы; упавший экземпляр перезапускается, другой в это
#     время отвечает;
#   - исходящее соединение и listen вне манифеста — EACCES;
#   - вызов вне профиля (fork) завершает процесс; страницы сверх бюджета
#     памяти — завершение (SIGKILL); дескрипторов не больше бюджета (EMFILE);
#   - задание консоли: ssh HOST run hello;
#   - файл с сегментом для записи и исполнения без исполняемой памяти не запускается.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip manifest: нет $BUN"; exit 0; }
source tools/env.sh
cargo build -q -p wsos-userland --target x86_64-unknown-none --release --target-dir "$WSOS_TARGET_DIR"
base=$(BUN=$BUN tools/bun-rootfs.sh)
# rootfs Bun (жёсткие ссылки рядом с кэшем, без копирования) и программы
# hostile под именами сценариев.
rootfs=$(dirname "$base")/test-manifest-rootfs
rm -rf "$rootfs"
cp -al "$base" "$rootfs"
for s in profile memory fds exec; do
    cp "$WSOS_TARGET_DIR/x86_64-unknown-none/release/hostile" "$rootfs/bin/hostile-$s"
done
# Первый сегмент — и записываемый, и исполняемый.
python3 - "$rootfs/bin/hostile-exec" "$rootfs/bin/hostile-wx" <<'PY'
import struct, sys
elf = bytearray(open(sys.argv[1], "rb").read())
at, = struct.unpack_from("<Q", elf, 32)
while struct.unpack_from("<I", elf, at)[0] != 1:
    at += 56
struct.pack_into("<I", elf, at + 4, 7)
open(sys.argv[2], "wb").write(elf)
PY
chmod +x "$rootfs/bin/hostile-wx"
keys=out/test-manifest-ssh
rm -rf "$keys"
mkdir -p "$keys"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys

source tools/qemu-server.sh
export ROOTFS=$rootfs MANIFEST=manifests/test.toml MEMORY=3G CPU=max TIMEOUT=300 APP_PORT=3000
start_server manifest
trap 'rm -rf "$rootfs" "$keys"; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
app=http://127.0.0.1:$((HOST_PORT + 2))
console() {
    timeout 120 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
wait_log() {
    for ((i = 0; i < $2; i++)); do
        grep -aq "$1" "$log" && return 0
        sleep 1
    done
    return 1
}

wait_log "app.1\[[0-9]*\]: load app listening" 180 && wait_log "app.0\[[0-9]*\]: load app listening" 30 ||
    fail "экземпляры не запустились: $(grep -a 'app\|apps:' "$log" | tail -4)"
log_has "manifest: 7 programs, 3 jobs" || fail "манифест не прочитан: $(grep -a 'apps:' "$log" | head -2)"

# Задания до программ.
log_has "job migrate: exited with code 0" || fail "задание migrate"
first_job=$(grep -an "job migrate: exited" "$log" | head -1 | cut -d: -f1)
first_app=$(grep -an "app.[01]\[[0-9]*\]: started" "$log" | head -1 | cut -d: -f1)
((first_job < first_app)) || fail "приложение запущено раньше задания migrate"
wait_log "broken: job fail failed with code 3: not started" 60 || fail "программа broken запущена после неуспешного задания"
log_lacks "broken\[[0-9]*\]: started" || fail "broken запущена"
echo "ok   задания: migrate до приложения, неуспех fail (код 3) — broken не запущена"

# Экземпляры: запросы расходятся по двум. В TCG Bun отвечает ~0,2 с на запрос,
# 24 запроса на одном ядре — до 6 с: запас по времени.
seen=$(for i in $(seq 24); do curl --silent --fail --max-time 20 "$app/whoami" & done; wait) || fail "/whoami"
instances=$(grep -o '"instance":"[0-9]*"' <<<"$seen" | sort -u | paste -sd' ')
[[ $instances == '"instance":"0" "instance":"1"' ]] || fail "запросы не расходятся по экземплярам: $instances"
echo "ok   экземпляры: 24 одновременных запроса получили оба ($instances)"

# Лимиты входной точки из манифеста и срок ответа программе.
log_has "gateway limits from the manifest: .*conns_per_ip: Some(40)" || fail "лимиты входной точки из манифеста не применены"
headers=$(curl --silent --fail --max-time 10 "$app/headers") || fail "/headers"
deadline=$(python3 -c 'import json,sys; print(json.load(sys.stdin).get("x-wsos-deadline", ""))' <<<"$headers")
python3 -c 'import sys,time; d=int(sys.argv[1]); now=time.time()*1000; sys.exit(0 if 20000 < d-now < 40000 else 1)' "$deadline" ||
    fail "X-WSOS-Deadline «$deadline» не через 30 с от сейчас"
grep -q '"x-wsos-deadline":"1"' <<<"$(curl --silent --fail --max-time 10 -H "X-WSOS-Deadline: 1" "$app/headers")" &&
    fail "X-WSOS-Deadline клиента дошёл до программы"
echo "ok   лимиты входной точки из манифеста; X-WSOS-Deadline через 30 с, подделка клиента отброшена"

# Отказы вне манифеста.
out=$(curl --silent --max-time 15 "$app/fetch?url=http://10.0.2.2:9/") || true
grep -q "^error" <<<"$out" || fail "исходящее вне манифеста: $out"
wait_log "outbound 10.0.2.2:9 is not in the manifest: EACCES" 10 || fail "нет строки об отказе в исходящем"
out=$(curl --silent --max-time 15 "$app/listen?port=4000") || true
grep -q "^error" <<<"$out" || fail "listen вне манифеста: $out"
wait_log "listen on port 4000 is not in the manifest: EACCES" 10 || fail "нет строки об отказе в listen"
# Bun при старте делает connect UDP на 127.0.0.1:65535 (так узнают свой
# адрес, не посылая пакетов): это не отказ.
log_lacks "outbound 127.0.0.1:65535" || fail "connect UDP без отправки посчитан исходящим"
# Свой адрес машины — не по `*:8080` (аудит 2026-12-16, H9): соединение
# осталось бы внутри машины, у соседей и служебных маршрутов.
own=$(grep -ao 'dhcp: ip [0-9.]*' "$log" | head -1 | cut -d' ' -f3)
own=${own:-10.0.2.15}
out=$(curl --silent --max-time 15 "$app/fetch?url=http://$own:8080/healthz") || true
grep -q "^error" <<<"$out" || fail "свой адрес $own:8080 по правилу *:8080: $out"
wait_log "outbound $own:8080 is not in the manifest: EACCES" 10 || fail "нет отказа к своему адресу $own:8080"
echo "ok   исходящее 10.0.2.2:9, свой адрес $own:8080 по *:8080 и listen 4000 вне манифеста — EACCES"

# Профиль и бюджеты.
wait_log "hostile-profile\[[0-9]*\]: syscall 57 (fork) is outside profile bun: killed" 30 || fail "fork вне профиля: $(grep -a 'hostile-profile' "$log" | tail -2)"
wait_log "memory budget of 16 MiB is used up" 30 || fail "бюджет памяти: $(grep -a 'hostile-memory' "$log" | tail -2)"
wait_log "hostile-memory\[[0-9]*\]: killed by signal 9 (SIGKILL): out of memory" 30 || fail "hostile-memory не завершён: $(grep -a 'hostile-memory' "$log" | tail -2)"
log_lacks "hostile-memory\[[0-9]*\]: FAIL" || fail "hostile-memory: 64 МиБ записаны при бюджете 16"
wait_log "hostile-fds\[[0-9]*\]: exited with code 0" 30 || fail "бюджет дескрипторов: $(grep -a 'hostile-fds' "$log" | tail -3)"
wait_log "hostile-exec\[[0-9]*\]: exited with code 0" 30 || fail "код не из выпуска: $(grep -a 'hostile-exec' "$log" | tail -3)"
wait_log "hostile-wx.*a segment is both writable and executable" 30 || fail "сегмент с записью и исполнением: $(grep -a 'hostile-wx' "$log" | tail -3)"
log_lacks "hostile-wx\[[0-9]*\]: started" || fail "hostile-wx запущена"
echo "ok   сегмент с записью и исполнением: без исполняемой памяти программа не запускается"
echo "ok   профиль cgo: файл выпуска отображён как код, /proc/self/maps — EACCES"
echo "ok   fork вне профиля bun — процесс завершён; 16 МиБ памяти — завершение (SIGKILL) на 64 МиБ; 16 дескрипторов — EMFILE"

# Задание консоли.
jobs=$(console jobs) || fail "ssh jobs"
grep -q "^hello " <<<"$jobs" || fail "jobs: $jobs"
out=$(console run hello) || fail "ssh run hello: $out"
grep -q "hello: exit code 0" <<<"$out" || fail "run hello: $out"
wait_log "job hello ran, exit 0" 10 || fail "вывод задания hello не в логе"
echo "ok   задание консоли: ssh run hello — код 0, вывод в логе"

# Упавший экземпляр перезапускается, другой отвечает.
curl --silent --max-time 5 "$app/exit" >/dev/null || true
wait_log "app.[01]: exited with code 1, restarting" 30 || fail "экземпляр не перезапускается"
ok=0
for i in $(seq 10); do
    curl --silent --fail --max-time 5 "$app/whoami" >/dev/null && ok=$((ok + 1))
done
((ok == 10)) || fail "во время перезапуска экземпляра ответили $ok из 10"
echo "ok   экземпляр упал и перезапускается, другой ответил на 10 из 10"

for m in user_syscall_denied user_outbound_denied user_memory_denied app_job_failures; do
    v=$(metric $m)
    ((v >= 1)) || fail "$m = $v"
done
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
echo "ok   manifest: user_syscall_denied $(metric user_syscall_denied), user_outbound_denied $(metric user_outbound_denied), user_memory_denied $(metric user_memory_denied), app_job_failures $(metric app_job_failures)"
