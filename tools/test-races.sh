#!/usr/bin/env bash
# Гонки системных вызовов в QEMU (userland/c/races.c): четыре потока на
# четырёх ядрах сталкивают вызовы над одним дескриптором, файлом, страницей или
# потоком, а итог сверяется с правилами Linux.
#   - сначала та же программа — на Linux этого компьютера: проверяются сами
#     проверки;
#   - затем в WS-OS. Ядро сверяет таблицы страниц со списком областей после
#     каждого вызова над памятью (фича vm-audit);
#   - после выхода не остаётся ни страниц, ни потоков программы.
#   SECONDS_RACE  секунд на проверку (4), RACES — имена проверок (все)
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
source tools/qemu-server.sh

mkdir -p out
work=$(mktemp -d out/test-races.XXXXXX)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/root/bin" "$work/root/tmp"
gcc -Wall -Wextra -Werror -O2 -pthread -static userland/c/races.c -o "$work/root/bin/races"
read -ra names <<<"${RACES:-}"
count=${#names[@]}
((count)) || count=$(grep -oE '^    \{"[a-z0-9-]+",|, *\{"[a-z0-9-]+",' userland/c/races.c | wc -l)
RACES_DIR=$work timeout 300 "$work/root/bin/races" 1 "${names[@]}" >"$work/linux.log" || fail_linux=1
[[ -z ${fail_linux:-} ]] && grep -qx "races done: $count" "$work/linux.log" ||
    { echo "FAIL races: на Linux: $(tail -2 "$work/linux.log")"; exit 1; }
echo "ok   races на Linux: проверок $count"

args=("${SECONDS_RACE:-4}" "${names[@]}")
printf -v list '"%s", ' "${args[@]}"
sed "s|\"/bin/races\", \"4\"|\"/bin/races\", ${list%, }|" manifests/races.toml >"$work/manifest.toml"
export ROOTFS=$work/root MANIFEST=$work/manifest.toml MEMORY=1G SMP=${SMP:-4} CPU=max FEATURES=vm-audit TIMEOUT=240
start_server races
trap 'rm -rf "$work"; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
# Проверка молчит дольше минуты сверх срока — программа выходит с ошибкой сама.
for ((i = 0; i < 900; i++)); do
    grep -aq "user: races\[[0-9]*\]: \(exited with code\|killed\)" "$log" && break
    log_lacks_now "EXCEPTION\|panicked\|panic:" || fail "ядро остановлено: $(grep -a -m1 'EXCEPTION\|panicked\|panic:' "$log")"
    kill -0 $qemu 2>/dev/null || fail "QEMU завершился"
    sleep 1
done
log_has "user: races\[[0-9]*\]: exited with code 0" || fail "$(grep -a 'races [a-z0-9-]*: FAIL\|races\[[0-9]*\]: \(killed\|exited\)' "$log" | head -3 | tr -d '\r')$(grep -a 'races [a-z0-9-]*: ok' "$log" | tail -1 | tr -d '\r')"
log_has "races done: $count" || fail "пройдены не все проверки"
curl --silent --fail --max-time 10 "$url/healthz" >/dev/null || fail "/healthz после гонок"
[[ $(program_pages) == 0 && $(program_threads) == 0 ]] ||
    fail "после выхода остались страниц $(program_pages), потоков $(program_threads)"
audits=$(metric vm_audits)
((audits > 0)) || fail "таблицы страниц не сверялись"
log_lacks "EXCEPTION\|panicked\|vm-audit: .*mismatch" || fail "ошибка в логе ядра"
grep -ao 'races [a-z0-9-]*: ok [0-9]*' "$log" | sed 's/races \(.*\): ok/\1/' | paste -sd, | sed 's/,/, /g; s/^/     /'
echo "ok   races: проверок $count на $SMP ядрах, сверок таблиц страниц $audits, после выхода не осталось ни страниц, ни потоков"
