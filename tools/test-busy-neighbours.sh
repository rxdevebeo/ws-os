#!/usr/bin/env bash
# Шесть программ считают без остановки, седьмая отвечает на короткие запросы:
# задержка соседа не растёт с числом занятых программ. SMP=1, затем SMP=2.
#   - медиана ответа рядом с ними — не больше трёх одиночных и ещё 5 мс;
#   - занятые делят процессор поровну;
#   - поток запросов к соседу занятых не останавливает.
# Без KVM доли и сроки грубее, поэтому сравнение — с той же машиной без нагрузки.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip busy-neighbours: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
source tools/qemu-server.sh
mkdir -p out
manifest=out/test-busy-neighbours.toml
{
    printf 'gateway_rate_per_ip = 100000\ngateway_burst_per_ip = 100000\n'
    printf '\n[program.site]\ncommand = ["/bin/bun", "/app/respond-site.js"]\nprofile = "bun"\nport = 3000\n'
    for n in 1 2 3 4 5 6; do
        printf '\n[program.h%s]\ncommand = ["/bin/bun", "/app/respond-hog.js"]\nprofile = "bun"\nport = 300%s\nenv = ["WORKERS=1"]\n' "$n" "$n"
    done
} >"$manifest"
own_names "$manifest" site h1 h2 h3 h4 h5 h6
# Без оптимизации ядра передача между потоками стоит в QEMU миллисекунды, и
# сборка мусора Bun, которая отпускает программу кусками по 2 мс, не кончается
# десятки секунд: такая программа не считает вовсе.
export PROFILE=${PROFILE:-release}
export ROOTFS=$rootfs MANIFEST=$manifest MEMORY=3G CPU=max TIMEOUT=600 APP_PORT=80
qemu=
trap 'kill $qemu 2>/dev/null; wait $qemu 2>/dev/null || true' EXIT
for smp in ${SMPS:-1 2}; do
    export SMP=$smp
    start_server busy-neighbours
    python3 -I - "$((HOST_PORT + 2))" "$smp" <<'EOF' || fail "SMP=$smp"
import http.client, statistics, sys, threading, time

port, smp = int(sys.argv[1]), sys.argv[2]
HOGS = [f"h{i}" for i in range(1, 7)]

def ask(c, program, path="/"):
    c.request("GET", path, headers={"Host": f"own-{program}.test"})
    r = c.getresponse()
    body = r.read().decode()
    if r.status != 200:
        raise RuntimeError(f"{program}{path}: {r.status}")
    return body

def one(program, path="/"):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    try:
        return ask(c, program, path)
    finally:
        c.close()

for p in ["site", *HOGS]:
    for left in range(180, -1, -1):
        try:
            one(p)
            break
        except (OSError, RuntimeError, http.client.HTTPException):
            if not left:
                sys.exit(f"{p} не отвечает")
            time.sleep(1)

def delay(seconds):
    c, times, until = http.client.HTTPConnection("127.0.0.1", port, timeout=60), [], time.monotonic() + seconds
    while time.monotonic() < until:
        t = time.monotonic()
        ask(c, "site")
        times.append((time.monotonic() - t) * 1000)
        time.sleep(0.01)
    return statistics.median(times)

def busy(during):
    """Занятые считают, пока идёт during(); что вернул он и сколько успели они."""
    for h in HOGS:
        one(h, "/count")
    for h in HOGS:
        one(h, "/do?what=cpu&s=14")
    time.sleep(2)
    out = during()
    for h in HOGS:
        for _ in range(60):
            text = one(h, "/count").split()
            if int(text[0]):
                break
            time.sleep(1)
        done.append(int(text[0]))
    return out

def flood():
    until, answers = time.monotonic() + 10, []
    def loop():
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
        while time.monotonic() < until:
            ask(c, "site")
            answers.append(1)
    threads = [threading.Thread(target=loop) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return len(answers) / 10

delay(3)  # прогрев JIT
alone = delay(6)
done = []
# Первые шаги счёта идут без оптимизированного кода и в десятки раз дольше:
# сравнивать программы можно только прогретыми. Начать обязаны все.
busy(lambda: None)
if not min(done):
    sys.exit(f"программа не начала считать за 14 с: {done}")
done.clear()
beside = busy(lambda: delay(10))
quiet = done[:]
done.clear()
rate = busy(flood)
print(f"     SMP={smp}: медиана {alone:.1f} мс в одиночку, {beside:.1f} рядом с занятыми; они успели {quiet}, под потоком запросов ({rate:.0f} в секунду) {done}")
bad = []
if beside > 3 * alone + 5:
    bad.append("задержка соседа растёт с числом занятых программ")
if min(quiet) * 2 < max(quiet):
    bad.append("занятые программы делят процессор не поровну")
if min(done) * 10 < min(quiet):
    bad.append("поток запросов остановил занятые программы")
sys.exit("; ".join(bad) or 0)
EOF
    log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
    kill "$qemu"
    wait "$qemu" 2>/dev/null || true
    echo "ok   busy-neighbours SMP=$smp"
done
