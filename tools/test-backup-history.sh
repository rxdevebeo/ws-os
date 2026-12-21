#!/usr/bin/env bash
# Копии с историей вне машины (tools/backups.py) в QEMU:
#   - приёмник забирает копии ключом role=backup; ключ ничего не меняет на
#     машине и не читает служебные файлы;
#   - данные одной программы испорчены несколько копий назад: по истории
#     находится последняя хорошая, из неё возвращается одна область /data,
#     соседняя сохраняет свои нынешние данные;
#   - то же из снимка на томе; имя чужой или небывалой области ничего не
#     меняет.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip backup-history: нет $BUN"; exit 0; }
source tools/env.sh
mkdir -p out
work=$(mktemp -d out/test-backup-history.XXXXXX)
keys=$(mktemp -d)
export HOST_PORT=${HOST_PORT:-19780}
port=$HOST_PORT
vm=
log=
cleanup() {
    [[ -z $vm ]] || { kill -9 "$vm" 2>/dev/null || true; wait "$vm" 2>/dev/null || true; }
    rm -rf "${keys:?}"
}
trap cleanup EXIT
fail() {
    echo "FAIL backup-history: $*, лог: $log" >&2
    exit 1
}

for key in host_ed25519 client backup; do ssh-keygen -q -t ed25519 -N '' -f "$keys/$key"; done
mkdir -p "$work/config/ssh"
python3 -I tools/ssh-keys.py host-seed "$keys/host_ed25519" >"$work/config/ssh/host_ed25519"
cp "$keys/client.pub" "$keys/authorized_keys"
echo "[127.0.0.1]:$((port + 1)) $(cut -d' ' -f1,2 "$keys/host_ed25519.pub")" >"$keys/known_hosts"
export FIRMWARE=${FIRMWARE:-bios}
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
WSOS_SSH_DIR="$keys" WSOS_TEST_ROUTES=1 OUT="$work/wsos.img" ROOTFS="$rootfs" \
    MANIFEST=manifests/backup-history.toml SECRETS="$work/config" tools/build.sh >"$work/build.log" 2>&1 ||
    { tail -30 "$work/build.log" >&2; exit 1; }

boot() { # boot ИМЯ
    log=$work/$1.log
    MACHINE=q35 MEMORY=2G CPU=max APP_PORT=3000 TLS_PORT=3001 IMG="$work/wsos.img" DISK= RELEASE_DISK= \
        DATA_DISK="$work/data.img" tools/qemu.sh </dev/null >"$log" 2>&1 &
    vm=$!
    for ((i = 0; i < 900; i++)); do
        (($(grep -ac 'volume app listening' "$log" 2>/dev/null) >= 2)) && return
        kill -0 "$vm" 2>/dev/null || break
        sleep .2
    done
    fail "программы не запустились"
}
halted() {
    for ((i = 0; i < 300; i++)); do
        kill -0 "$vm" 2>/dev/null || { vm=; return; }
        sleep .2
    done
    fail "машина не перезагрузилась"
}
key=client
console() {
    timeout 120 ssh -F /dev/null -p "$((port + 1))" -o UserKnownHostsFile="$keys/known_hosts" \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/$key" wsos@127.0.0.1 "$@"
}
get() { curl --silent --show-error --fail-with-body --max-time 60 "http://127.0.0.1:$1$2"; }
app() { get "$((port + 2))" "$1"; }
side() { get "$((port + 3))" "$1"; }
store=$work/copies
pull() {
    sleep 1.1 # имя копии — с точностью до секунды
    python3 -I tools/backups.py pull wsos@127.0.0.1 "$store" --port "$((port + 1))" \
        --key "$keys/backup" --known-hosts "$keys/known_hosts" --ssh 'ssh -F /dev/null' >>"$work/pull.log" 2>&1
}
last() { basename "$(ls "$store"/*.tar | tail -1)" .tar; }

truncate -s 256M "$work/data.img"
boot a1
app /init >/dev/null || fail "/init app"
side /init >/dev/null || fail "/init side"
out=$(console "key add role=backup expires=never $(cat "$keys/backup.pub")" </dev/null) || fail "key add: $out"

# --- Ключ копий ----------------------------------------------------------------
key=backup
console volume snapshots </dev/null >/dev/null || fail "role=backup: volume snapshots"
for command in 'volume export --system' 'volume get .apps/app/app.db' 'volume ls' 'volume snapshot x' \
    'volume drop x' 'volume restore x' 'volume import --replace' 'key add x' 'quarantine app' log ps reboot; do
    console "$command" </dev/null >/dev/null && fail "role=backup: $command разрешена"
done
key=client
console keys </dev/null | grep -q 'role=backup' || fail "keys без роли"
echo "ok   ключ role=backup только забирает выгрузку"

# --- История: порча между второй и третьей копиями ------------------------------
for k in 1 2 3 4 5 6 7 8 9 10; do app "/insert?k=$k" >/dev/null && side "/insert?k=$k" >/dev/null || fail "вставка"; done
pull || fail "первая копия: $(tail -3 "$work/pull.log")"
app "/insert?k=11" >/dev/null && side "/insert?k=11" >/dev/null
pull || fail "вторая копия"
good=$(last)
app "/delete?from=1&to=6" >/dev/null || fail "порча"
for k in 12 13; do
    app "/insert?k=$k" >/dev/null && side "/insert?k=$k" >/dev/null
    pull || fail "копия $k"
done
side "/insert?k=14" >/dev/null
console metrics </dev/null | grep -Eq '^(wsos_)?vol_export_time_seconds [1-9][0-9]{9}' || fail "нет времени выгрузки в метриках"
python3 -I tools/backups.py check "$store" >/dev/null || fail "check: свежая копия не видна"
python3 -I tools/backups.py verify "$store" >/dev/null || fail "verify"
python3 -I tools/backups.py list "$store" --area app >"$work/list.txt"
rows=$(grep -o 't=[0-9]*' "$work/list.txt" | tr '\n' ' ')
[[ $rows == 't=10 t=11 t=6 t=7 ' ]] || fail "история строк app: $rows"
python3 -I tools/backups.py diff "$store" "$good" "$(last)" --area app | grep -q 't: 11 → 7' || fail "diff"
echo "ok   по истории копий видно, где пропали строки: $rows"

# --- Возврат одной области -------------------------------------------------------
out=$(console volume import --replace --area nobody <"$store/$good.tar") && fail "небывалая область принята"
grep -q 'no .apps/nobody in the archive' <<<"$out" || fail "отказ без причины: $out"
console volume import --replace --area ../side <"$store/$good.tar" >/dev/null && fail "путь вместо имени области"
console volume import --area app <"$store/$good.tar" >/dev/null && fail "возврат области без --replace"
[[ $(app '/count?from=1&to=100') == 7 ]] || fail "отказы изменили данные"
out=$(console volume import --replace --area app <"$store/$good.tar") || fail "возврат области: $out"
before=$(sed -n 's/.*snapshot \(before-[0-9-]*\)$/\1/p' <<<"$out")
[[ -n $before ]] || fail "нет снимка прежних файлов: $out"
halted
boot a2
[[ $(app /check) == ok && $(side /check) == ok ]] || fail "integrity_check после возврата"
[[ $(app '/count?from=1&to=100') == 11 ]] || fail "строк app: $(app '/count?from=1&to=100'), ждали 11"
[[ $(side '/count?from=1&to=100') == 14 ]] || fail "строк side: $(side '/count?from=1&to=100'), ждали 14"
key=backup
console version </dev/null >/dev/null || fail "ключи консоли потеряны"
key=client
echo "ok   область app возвращена из копии $good, side сохранила нынешние данные"

# --- То же из снимка на томе -------------------------------------------------------
side "/insert?k=15" >/dev/null
console volume restore "$before" --area nobody </dev/null >/dev/null && fail "небывалая область снимка"
out=$(console volume restore "$before" --area app </dev/null) || fail "volume restore --area: $out"
halted
boot a3
[[ $(app '/count?from=1&to=100') == 7 ]] || fail "строк app из снимка: $(app '/count?from=1&to=100')"
[[ $(side '/count?from=1&to=100') == 15 ]] || fail "строк side после снимка: $(side '/count?from=1&to=100')"
pull || fail "копия после возвратов"
echo "ok   volume restore --area меняет одну область"
cat "$work"/a*.log | grep -v "the previous boot ended with a kernel failure" | grep -q "EXCEPTION\|panicked" && fail "ошибка в логе ядра"
true
