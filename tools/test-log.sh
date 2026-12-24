#!/usr/bin/env bash
# Лог (kernel/src/serial.rs, kernel/src/logfile.rs, крейт logrec) в QEMU:
#   1. `log` — с временем UTC, `--json` — объект на строку, `--logfmt`;
#      недоверенный вывод программы не портит ни строк, ни полей, COM1 —
#      в прежнем виде;
#   2. после штатной перезагрузки `log N` показывает и прошлую загрузку;
#   3. после обрыва питания — всё, что старше периода записи; предупреждение —
#      сразу;
#   4. журнал запросов программы не теряется, пока соседи молчат: 600 строк
#      разом (раньше — 200); поток больше предела не вытесняет строки ядра и не
#      идёт в COM1; обрезанная строка помечена;
#   5. файл лога — кольцо в пределах `log_mib`, порядок строк не нарушен.
set -euo pipefail
cd "$(dirname "$0")/.."
test_case=${1:-all}
case "$test_case" in
    all|core|flood|power|wrap) ;;
    *) echo "usage: $0 [all|core|flood|power|wrap]" >&2; exit 2 ;;
esac
source tools/env.sh
source tools/log.sh
mkdir -p out
work=$(mktemp -d out/test-log.XXXXXX)
keys=$(mktemp -d)
export HOST_PORT=${HOST_PORT:-19860} FIRMWARE=${FIRMWARE:-bios}
vm=
log=
stop() {
    [[ -n $vm ]] || return 0
    kill -9 "$vm" 2>/dev/null || true
    wait "$vm" 2>/dev/null || true
    vm=
}
cleanup() {
    stop
    rm -f "${keys:?}"/{host_ed25519,client}{,.pub} "${keys:?}/authorized_keys"
    rmdir "${keys:?}"
}
trap cleanup EXIT
fail() {
    echo "FAIL log: $*, лог: $log" >&2
    exit 1
}
for key in host_ed25519 client; do ssh-keygen -q -t ed25519 -N '' -f "$keys/$key"; done
cp "$keys/client.pub" "$keys/authorized_keys"
mkdir -p "$work/config/ssh"
python3 -I tools/ssh-keys.py host-seed "$keys/host_ed25519" >"$work/config/ssh/host_ed25519"
build_started=$SECONDS
rootfs=$work/root
mkdir -p "$rootfs/bin"
gcc -Wall -Wextra -Werror -static -O2 userland/c/log-fixture.c -o "$rootfs/bin/log-fixture"
WSOS_SSH_DIR="$keys" OUT="$work/wsos.img" ROOTFS="$rootfs" \
    MANIFEST=manifests/log.toml SECRETS="$work/config" tools/build.sh >"$work/build.log" 2>&1 ||
    { tail -30 "$work/build.log" >&2; exit 1; }
echo "log: rootfs and image $((SECONDS - build_started)) s"
# Кольцо — меньшее из `log_mib` (1 МиБ в manifests/log.toml), 1/32 тома и
# 1/32 предела файлов в памяти. Том не меньше 128 МиБ (wsos_store::MIN_BLOCKS),
# поэтому кольцо задаёт `log_mib`. Поток — около 1,3 кольца.
disk_size=128M
spam_lines=432
min_bytes=880000
max_bytes=1320000
truncate -s "$disk_size" "$work/data.img"

boot() { # boot ИМЯ
    local started=$SECONDS
    log=$work/$1.log
    MACHINE=q35 MEMORY=256M APP_PORT=3000 IMG="$work/wsos.img" DISK= RELEASE_DISK= \
        DATA_DISK="$work/data.img" tools/qemu.sh </dev/null >"$log" 2>&1 &
    vm=$!
    for ((i = 0; i < 600; i++)); do
        if grep -aq 'log app listening' "$log"; then
            echo "log: boot $1 $((SECONDS - started)) s"
            return
        fi
        kill -0 "$vm" 2>/dev/null || break
        sleep .2
    done
    fail "программа не запустилась"
}
reboot() { # reboot ИМЯ — штатная перезагрузка: QEMU с -no-reboot выходит
    console reboot >/dev/null || true
    for ((i = 0; i < 300; i++)); do
        kill -0 "$vm" 2>/dev/null || break
        sleep .2
    done
    ((i < 300)) || fail "машина не перезагрузилась"
    wait "$vm" 2>/dev/null || true
    vm=
    boot "$1"
}
console() {
    timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes \
        -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
app() { curl -sf --max-time 60 -o /dev/null "http://127.0.0.1:$((HOST_PORT + 2))$1" "${@:2}" || fail "$1"; }

boot first
if [[ $test_case == all || $test_case == core ]]; then
evil=$'ы \xe2\x80\xae "quoted" back\\slash \e[2J level=error {"x":1}'
app /out --data-binary "$evil"
app /err --data-binary "first boot on stderr"
sleep 1
console log 30 >"$work/text"
console log 300 --json >"$work/json"
console log 300 --logfmt >"$work/logfmt"
python3 -I - "$work" <<'PY' || fail "формат вывода"
import datetime, json, re, sys
work = sys.argv[1]
evil = 'ы \u202e "quoted" back\\slash \x1b[2J level=error {"x":1}'
text = open(f"{work}/text", encoding="utf-8", newline="\n").read()
assert "\x1b" not in text, "управляющий символ дошёл до терминала"
for line in text.splitlines():
    assert re.match(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3} \w+: ", line), line
records = [json.loads(l) for l in open(f"{work}/json", encoding="utf-8", newline="\n")]
assert len(records) > 50, len(records)
now = datetime.datetime.now(datetime.timezone.utc)
for r in records:
    assert {"time", "level", "subsystem", "msg", "source", "uptime_ms"} <= r.keys(), r
    age = now - datetime.datetime.fromisoformat(r["time"])
    assert abs(age) < datetime.timedelta(minutes=5), r
[mine] = [r for r in records if r["msg"] == evil]
assert (mine["program"], mine["stream"], mine["level"]) == ("app", "stdout", "info"), mine
assert mine["source"] == "program", mine
assert {r["source"] for r in records if "stream" not in r} <= {"kernel", "mixed"}
assert "\u202e" not in text and "\\u{202e}" in text, "невидимый символ дошёл до терминала"
assert any(r.get("stream") == "stderr" and r["msg"] == "first boot on stderr" for r in records)
assert not any(r["subsystem"] == "x" or "\n" in r["msg"] for r in records)
logfmt = open(f"{work}/logfmt", encoding="utf-8", newline="\n").read().splitlines()
assert all(re.match(r"time=\S+Z level=(info|warning|error) subsystem=\S+ msg=", l) for l in logfmt)
PY
log_has '^\[ *[0-9]*\] user: app\[[0-9]*\]: first boot on stderr' || fail "строка COM1"
log_lacks 'нет такой строки' # лог затих
grep -aq $'\e\[2J' <(sed 1,20d "$log") && fail "управляющий символ в COM1"
console log bad >/dev/null && fail "log bad принят"
echo "ok   текст с UTC, NDJSON и logfmt; вывод программы — в своём поле"

reboot second
console log 2000 >"$work/second"
(($(grep -c '^--- boot ' "$work/second") == 2)) || fail "разделители: $(grep -- '--- boot' "$work/second")"
grep -q 'first boot on stderr' "$work/second" || fail "нет строк прошлой загрузки"
(($(console log 10 | wc -l) == 10)) || fail "log 10 — не 10 строк"
awk '/^--- boot/ { n++ } n == 1 && / metrics: / { bad = 1 } END { exit bad }' "$work/second" ||
    fail "счётчики попали на том"
console log 2000 --json | python3 -I -c 'import json,sys
for l in sys.stdin: json.loads(l)' || fail "NDJSON с прошлой загрузкой"
echo "ok   после перезагрузки: $(wc -l <"$work/second") строк, две загрузки"
fi

if [[ $test_case == flood ]]; then
    app "/flood?n=600"
    sleep 3
    got=$(console log 3000 | grep -c 'flood [0-9]* GET') || true
    echo "log: из 600 строк разом в логе $got"
    ((got == 600)) || fail "из 600 строк в логе $got"
    app "/long?n=6000"
    app "/flood?n=20000"
    sleep 5
    app /out -d "after the flood"
    sleep 35
    console log 100000 >"$work/flood"
    grep -q 'abcdefg.*\.\.\. (1904 more bytes)$' "$work/flood" || fail "обрезанная строка не помечена"
    grep -q 'lines suppressed: more than 50 a second' "$work/flood" || fail "о потере строк не сказано"
    # Сообщение о подавленных — не чаще раза в секунду: под потоком оно само
    # становилось потоком (две строки из трёх) и вытесняло остальное.
    notices=$(grep 'lines suppressed: more than 50 a second' "$work/flood" | cut -c1-19 | uniq -c | sort -rn | awk 'NR == 1 { print $1 }')
    ((notices <= 2)) || fail "сообщений о подавленных строках за секунду: $notices"
    # Этого может и не быть: отставший порт пропускает строки ещё до предела.
    held=$({ grep -a 'program lines are not on this port' "$log" || true; } | tr -d '[]' | awk '{ print int($1 / 1000) }' | uniq -c | sort -rn | awk 'NR == 1 { print $1 }')
    ((${held:-0} <= 2)) || fail "сообщений о строках не для COM1 за секунду: $held"
    grep -q 'did not reach the volume' "$work/flood" && fail "часть лога не дошла до тома"
    grep -q ' user: app\[[0-9]*\]: started' "$work/flood" || fail "поток вытеснил строки ядра"
    com1=$(grep -ac 'flood [0-9]* GET' "$log")
    ((com1 < 1700)) || fail "в COM1 ушло $com1 строк потока"
    log_flood=$(grep -c 'flood [0-9]* GET' "$work/flood")
    echo "ok   поток в 20000 строк: в логе $log_flood, в COM1 $com1; строки ядра целы"
fi
if [[ $test_case == all || $test_case == power ]]; then
app /out -d "before the power cut"
sleep 40
app /out -d "lost with the power"
stop
boot third
console log 3000 >"$work/third"
grep -q 'before the power cut' "$work/third" || fail "строка старше периода записи потеряна"
expected_boots=2
if [[ $test_case == all ]]; then expected_boots=3; fi
(($(grep -c '^--- boot ' "$work/third") == expected_boots)) || fail "ожидалось загрузок: $expected_boots"
echo "ok   после обрыва питания: строка старше 30 с на месте"
fi
if [[ $test_case == wrap ]]; then
    app /err --data-binary "first boot on stderr"
    console log 100 | grep 'first boot on stderr' >/dev/null || fail "начальная строка не записана"
fi

if [[ $test_case == all || $test_case == wrap ]]; then
# 50 строк в секунду, строка в 3 КБ стоит как 16: быстрее ядро их подавит.
for ((n = 0; n < spam_lines; n += 12)); do
    app "/spam?from=$n&n=12"
    ((n + 12 == spam_lines)) || sleep 4.2
done
# Штатная перезагрузка сама сбрасывает хвост. Периодическая запись
# проверяется отдельно сценарием core с отключением питания.
app /out -d "after the spam"
reboot fourth
console log 100000 >"$work/fourth"
grep -q 'after the spam' "$work/fourth" || fail "конец лога потерян"
grep -q 'first boot on stderr' "$work/fourth" && fail "кольцо не вытеснило старое"
spam=$(sed -n 's/.*app\[[0-9]*\]: spam \([0-9]*\) .*/\1/p' "$work/fourth")
sort -nc <<<"$spam" || fail "порядок строк нарушен"
grep -q 'did not reach the volume' "$work/fourth" && fail "часть лога не дошла до тома"
[[ $(sort -n <<<"$spam" | awk 'NR > 1 && $1 != p + 1 { bad++ } { p = $1 } END { print bad + 0 }') == 0 ]] || fail "пропуски в потоке"
# Поток программы вытесняет её же строки, а строки ядра первой загрузки целы.
awk '/^--- boot/ { n++ } n == 1 && / user: app\[[0-9]*\]: started/ { ok = 1 } END { exit !ok }' "$work/fourth" ||
    fail "программа вытеснила строки ядра"
python3 -I - "$work/fourth" <<'PY' || fail "записи не по времени"
import datetime, sys
last = None
for line in open(sys.argv[1], encoding="utf-8", newline="\n"):
    if line.startswith("--- boot"):
        last = None
        continue
    now = datetime.datetime.fromisoformat(line[:23])
    # Время до запуска часов восстановлено с точностью до мс.
    assert last is None or now >= last - datetime.timedelta(milliseconds=5), line[:200]
    last = now
PY
size=$(wc -c <"$work/fourth")
((size > min_bytes && size < max_bytes)) || fail "в логе $size байт при томе $disk_size"
(($(tail -n 1 <<<"$spam") == spam_lines - 1)) || fail "последняя строка потока: $(tail -n 1 <<<"$spam")"
echo "ok   кольцо на томе: $size байт, $(wc -l <<<"$spam") длинных строк по порядку"
fi
(($(console metrics | awk '$1 == "vol_errors" { print $2 }') == 0)) || fail "ошибки тома"
grep -aq "EXCEPTION\|panicked" "$work"/*.log && fail "ошибка в логе ядра"
true
