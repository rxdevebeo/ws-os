#!/usr/bin/env bash
# Программа без остановки сбрасывает кэш ответов (userland/c/purge-flood.c):
# команды выполняет входная точка, общая для всех. Принято не больше 512 в
# секунду, а соседка, у которой в кэше тысячи ответов, отвечает как прежде.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/qemu-server.sh
mkdir -p out
work=$(mktemp -d out/test-purge-flood.XXXXXX)
root=$work/root
mkdir -p "$root/bin"
gcc -Wall -Wextra -Werror -O2 -static -pthread userland/c/purge-flood.c -o "$root/bin/purge-flood"
cat >"$work/manifest.toml" <<'TOML'
cache_mib = 32

[program.hog]
command = ["/bin/purge-flood"]
profile = "python"
port = 3000

[program.calm]
command = ["/bin/purge-flood"]
profile = "python"
port = 3100
TOML
# Порты программ на хосте: hog — HOST_PORT+2, calm — HOST_PORT+3.
export APP_PORT=3000 TLS_PORT=3100
export PROFILE=${PROFILE:-release} ROOTFS=$root MANIFEST=$work/manifest.toml MEMORY=${MEMORY:-1G} SMP=${SMP:-2} CPU=${CPU:-max}
export DISK= RELEASE_DISK= DATA_DISK= FILES_DISK= TIMEOUT=${TIMEOUT:-600}
start_server purge-flood
hog=http://127.0.0.1:$((HOST_PORT + 2)) calm=http://127.0.0.1:$((HOST_PORT + 3))
for u in "$hog" "$calm"; do
    for ((i = 0; i < 60; i++)); do
        ! curl --silent --fail --max-time 2 "$u/" >/dev/null || break
        sleep 1
    done
    ((i < 60)) || fail "$u не отвечает"
done
# calm ЧИСЛО — столько разных страниц одним соединением: медиана и p99, мкс.
calm() {
    python3 -I - "$((HOST_PORT + 3))" "$1" <<'PY'
import http.client, sys, time
c = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=30)
took = []
for i in range(int(sys.argv[2])):
    start = time.perf_counter()
    c.request("GET", f"/page/{i % 4000}")
    r = c.getresponse()
    r.read()
    if r.status != 200:
        sys.exit(f"ответ {r.status}")
    took.append(time.perf_counter() - start)
took.sort()
print(int(took[len(took) // 2] * 1e6), int(took[len(took) * 99 // 100] * 1e6))
PY
}
calm 4000 >/dev/null || fail "страницы соседки не попали в кэш"
read -r median p99 <<<"$(calm 8000)"
curl --silent --fail --max-time 10 "$hog/flood" >/dev/null || fail "/flood"
sleep 1
began=$(curl --silent --fail --max-time 30 "$hog/count") || fail "/count"
start=$(date +%s%N)
read -r median2 p992 <<<"$(calm 8000)"
[[ -n ${p992:-} ]] || fail "соседка под потоком не ответила"
ended=$(curl --silent --fail --max-time 30 "$hog/count") || fail "/count под потоком"
ms=$((($(date +%s%N) - start) / 1000000))
taken=$((${ended% *} - ${began% *})) refused=$((${ended#* } - ${began#* }))
said="соседка: медиана $median → $median2 мкс, p99 $p99 → $p992 мкс; команд за $ms мс принято $taken, отвергнуто $refused"
((refused > taken)) || fail "потока не было: $said"
# Край секунды: начатая и последняя.
((taken <= 512 * (ms / 1000 + 2))) || fail "принято больше 512 в секунду: $said"
((median2 <= 4 * median + 2000)) || fail "соседка ждёт: $said"
log_lacks_now 'panicked\|EXCEPTION' || fail "ядро: $(grep -a -m1 'panicked\|EXCEPTION' "$log")"
echo "ok   поток команд сброса кэша: $said"
kill -9 "$qemu"
wait "$qemu" 2>/dev/null || true
rm -rf -- "$work"
