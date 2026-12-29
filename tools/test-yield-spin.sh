#!/usr/bin/env bash
# Поток, который ждёт другого на sched_yield (так ждут замка JavaScriptCore и
# многие библиотеки), не занимает процессор раньше того, кого ждёт, и раньше
# соседней программы (userland/c/yield-spin.c). Одно ядро: ждать негде больше.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/qemu-server.sh
mkdir -p out
work=$(mktemp -d out/test-yield-spin.XXXXXX)
root=$work/root
mkdir -p "$root/bin"
gcc -Wall -Wextra -Werror -O2 -static -pthread userland/c/yield-spin.c -o "$root/bin/yield-spin"
cat >"$work/manifest.toml" <<'TOML'
[program.work]
command = ["/bin/yield-spin", "work"]
profile = "unrestricted"
restart = false

[program.calc]
command = ["/bin/yield-spin", "calc"]
profile = "unrestricted"
restart = false
TOML
export PROFILE=${PROFILE:-release} ROOTFS=$root MANIFEST=$work/manifest.toml MEMORY=256M SMP=${SMP:-1} TIMEOUT=${TIMEOUT:-600}
start_server yield-spin
for ((i = 0; i < 240; i++)); do
    log_lacks_now 'panicked\|EXCEPTION' || fail "ядро: $(grep -a -m1 'panicked\|EXCEPTION' "$log")"
    ! tr -d '\r' <"$log" | grep -q 'work\[[0-9]*\]: done' || break
    sleep 1
done
((i < 240)) || fail "поток, которого ждут, не закончил за 4 минуты"
python3 -I - "$log" <<'EOF' || fail "дележ процессора"
import re, sys
took, rate, phase = {}, {"alone": [], "spin": []}, None
for line in open(sys.argv[1], errors="replace"):
    if m := re.search(r"work\[\d+\]: (.*)", line):
        words = m[1].split()
        if words[0] == "phase":
            phase = words[1]
        elif words[0] == "took":
            took[words[1]], phase = float(words[2]), None
    elif (m := re.search(r"calc\[\d+\]: calc (\d+)", line)) and phase:
        rate[phase].append(int(m[1]))
# Первая секунда части захватывает и время до неё.
mean = {k: sum(v[1:]) / max(len(v) - 1, 1) for k, v in rate.items()}
print(f"     кусок счёта: {took['alone']:.1f} с без ждущего, {took['spin']:.1f} с ждущим; "
      f"сосед в секунду: {mean['alone']:.0f} и {mean['spin']:.0f}")
bad = []
if took["spin"] > 4 * took["alone"]:
    bad.append("ждущий на sched_yield не даёт работать тому, кого ждёт")
# Две программы считают: каждой — половина ядра, хотя одна из них часто
# зовёт ядро, а другая нет.
if not 1.6 <= took["alone"] / 2 <= 2.8:
    bad.append("две программы делят процессор не поровну")
if mean["spin"] * 2 < mean["alone"]:
    bad.append("ждущий на sched_yield отнимает процессор у соседа")
sys.exit("; ".join(bad) or 0)
EOF
echo "ok   yield-spin"
kill -9 "$qemu"
wait "$qemu" 2>/dev/null || true
rm -rf -- "$work"
