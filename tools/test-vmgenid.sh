#!/usr/bin/env bash
# Клоны одного снимка машины с памятью в QEMU (-device vmgenid):
#   - снимок, продолженный дважды с прежним поколением, работает дальше, а
#     случайные числа всё равно расходятся: генератор на каждой выдаче
#     подмешивает счётчик тактов и RDRAND;
#   - с новым поколением каждый клон расходится с первой же выдачи, пишет
#     событие, перезагружается один раз и отвечает со своими данными.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip vmgenid: нет $BUN"; exit 0; }
source tools/env.sh
source tools/log.sh
mkdir -p out
work=$(mktemp -d out/test-vmgenid.XXXXXX)
export HOST_PORT=${HOST_PORT:-19880}
port=$HOST_PORT
qmp=$((port + 4))
vm=
log=
stop() {
    [[ -n $vm ]] || return 0
    kill -9 "$vm" 2>/dev/null || true
    wait "$vm" 2>/dev/null || true
    vm=
}
trap stop EXIT
fail() {
    echo "FAIL vmgenid: $*, лог: $log" >&2
    exit 1
}
export FIRMWARE=${FIRMWARE:-bios}
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
OUT="$work/wsos.img" ROOTFS="$rootfs" MANIFEST=manifests/vmgenid.toml tools/build.sh >"$work/build.log" 2>&1 ||
    { tail -30 "$work/build.log" >&2; exit 1; }

start() { # start ИМЯ ДИСК ПОКОЛЕНИЕ [аргументы QEMU]
    log=$work/$1.log
    local disk=$2 guid=$3
    shift 3
    MACHINE=q35 MEMORY=1G CPU=max APP_PORT=3000 IMG="$work/wsos.img" DISK= RELEASE_DISK= QEMU_REBOOT=1 \
        QMP_PORT=$qmp DATA_DISK="$disk" tools/qemu.sh -device "vmgenid,guid=$guid" "$@" </dev/null >"$log" 2>&1 &
    vm=$!
}
marker() { # marker СТРОКА [СЕКУНД]
    for ((i = 0; i < ${2:-180} * 5; i++)); do
        grep -aq -- "$1" "$log" 2>/dev/null && return
        kill -0 "$vm" 2>/dev/null || break
        sleep .2
    done
    fail "нет строки '$1'"
}
app() { curl --silent --show-error --fail-with-body --max-time 20 "http://127.0.0.1:$((port + 2))$1"; }
randoms() { grep -ao 'random [0-9a-f]\{32\}' "$1" | sort -u; }

first=11111111-1111-1111-1111-111111111111
truncate -s 128M "$work/data.img"
start origin "$work/data.img" "$first"
marker 'vmgenid app listening'
log_has 'vmgenid: VM generation' || fail "ядро не нашло устройство поколения"
[[ $(app '/mark?v=before') == before ]] || fail "запись до снимка"
sleep 2
python3 -I tools/qmp.py "127.0.0.1:$qmp" migrate "{\"uri\": \"exec:cat > $PWD/$work/state\"}" >/dev/null || fail "снимок"
for ((i = 0; i < 300; i++)); do
    state=$(python3 -I tools/qmp.py "127.0.0.1:$qmp" query-migrate)
    grep -q '"completed"' <<<"$state" && break
    grep -q '"failed"' <<<"$state" && fail "снимок: $state"
    sleep .2
done
((i < 300)) || fail "снимок не закончен"
stop

clone() { # clone ИМЯ ПОКОЛЕНИЕ
    cp --sparse=always "$work/data.img" "$work/$1.img"
    start "$1" "$work/$1.img" "$2" -incoming "exec:cat $PWD/$work/state"
}

# differ КЛОН КЛОН — среди чисел, выданных после снимка, нет общих. Вывод,
# который ждал порта в памяти снимка, у клонов один и тот же до байта: это
# начало логов до первого различия, и оно не считается.
differ() {
    local a=$work/$1 b=$work/$2 from same
    from=$({ LC_ALL=C cmp "$a" "$b" || true; } | awk '{ print $NF }')
    [[ $from =~ ^[0-9]+$ ]] || fail "$1 $2: логи не различаются"
    tail -n "+$from" "$a" >"$a.after"
    tail -n "+$from" "$b" >"$b.after"
    [[ -n $(randoms "$a.after") && -n $(randoms "$b.after") ]] || fail "$1 $2: нет чисел после снимка"
    same=$(comm -12 <(randoms "$a.after") <(randoms "$b.after") | wc -l)
    ((same == 0)) || fail "$1 $2: одинаковых чисел $same"
}

# --- Поколение прежнее ----------------------------------------------------------
for name in same1 same2; do
    clone "$name" "$first"
    marker 'random ' 60
    sleep 2
    grep -aq 'restored from a snapshot' "$log" && fail "$name: ложная смена поколения"
    [[ $(app /mark) == before ]] || fail "$name: программа не отвечает"
    stop
done
differ same1.log same2.log
echo "ok   прежнее поколение: программа отвечает, общих чисел нет"

# --- Клоны с новым поколением ---------------------------------------------------
n=2
for name in new1 new2; do
    clone "$name" "$n$n$n$n$n$n$n$n-$n$n$n$n-$n$n$n$n-$n$n$n$n-$n$n$n$n$n$n$n$n$n$n$n$n"
    n=$((n + 1))
    marker 'restored from a snapshot or cloned' 60
    marker 'vmgenid app listening'
    # Числа до перезагрузки: их выдал генератор из снимка.
    sed '/vmgenid: VM generation/,$d' "$log" >"$work/$name.before"
    [[ -n $(randoms "$work/$name.before") ]] || fail "$name: нет чисел между снимком и перезагрузкой"
    [[ $(app /mark) == before ]] || fail "$name: данные после перезагрузки"
    sleep 3
    (($(grep -ac 'vmgenid: VM generation' "$log") == 1)) || fail "$name: перезагрузок не одна"
    stop
done
differ new1.before new2.before
differ new1.before same1.log
differ new2.before same1.log
echo "ok   клоны с новым поколением: общих чисел нет, по одной перезагрузке, данные на месте"
cat "$work"/*.log | grep -q "EXCEPTION\|panicked" && fail "ошибка в логе ядра"
true
