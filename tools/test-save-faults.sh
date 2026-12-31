#!/usr/bin/env bash
# Том /data или диск /db не принимает записей (tools/nbd-faults.py), в QEMU:
#   - fsync и syncfs говорят об ошибке своего диска, а не соседнего, и удачная
#     фиксация имён не прячет ошибку файла; syncfs с чужим номером — EBADF;
#   - boot confirm и reboot говорят, что не записано;
#   - проба выпуска ждёт, пока том снова пишет, и подтверждается сама;
#   - запись с O_DSYNC во время подмены дескриптора: при отказе тома — ошибка;
#   - диск выпусков не принял пробу с удержанием (release set --hold): отказ, и на
#     диске пробы нет;
#   - диск выпусков не принял подтверждение: release confirm — отказ, проба
#     повторяет его; не принял отмену — запись повторяется до перезагрузки;
#   - диск не ответил на саму подмену файлов: команда не обещает прежних;
#   - возврат к снимку, который том не записал: прежние файлы и служебные
#     записи целы, следующая загрузка — с ними;
#   - остановка с неисправным диском оставляет запись в журнале.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
source tools/qemu-server.sh

mkdir -p out
work=$(mktemp -d out/test-save-faults.XXXXXX)
keys=$(mktemp -d)
secrets=$keys/secrets
qemu=
disks=()
off() {
    [[ -n $qemu ]] || return 0
    kill "$qemu" 2>/dev/null || true
    wait "$qemu" 2>/dev/null || true
    qemu=
}
cleanup() {
    off
    ((!${#disks[@]})) || kill "${disks[@]}" 2>/dev/null || true
    rm -rf "$keys"
}
trap cleanup EXIT
mkdir -p "$secrets/audit" "$secrets/release" "$work/rootfs/bin"
for k in host_ed25519 client release; do ssh-keygen -q -t ed25519 -N "" -C "wsos-test-$k" -f "$keys/$k"; done
cp "$keys/client.pub" "$keys/authorized_keys"
cp "$keys/release.pub" "$secrets/release/ed25519.pub"
python3 -c 'import secrets; print(secrets.token_hex(32))' >"$secrets/audit/key"
gcc -Wall -Wextra -Werror -static -O2 userland/c/save-faults.c -o "$work/rootfs/bin/save-faults" -pthread
truncate -s 160M "$work/data.img" "$work/rel.img" "$work/db.img"
cat >"$work/image.toml" <<'TOML'
volume = true
audit = true

[program.app]
command = ["/bin/save-faults"]
profile = "unrestricted"
threads = 4
db = true
db_mib = 32
TOML
{ echo "# выпуск"; cat "$work/image.toml"; } >"$work/next.toml"
wsos_bundle "$work/next.img" --rootfs "$work/rootfs" --manifest "$work/next.toml" >/dev/null
# Этот никогда не готов: порт программы bad никто не слушает.
{ cat "$work/image.toml"; printf '\n[program.bad]\ncommand = ["/bin/save-faults"]\nprofile = "unrestricted"\nthreads = 4\ndb = true\ndb_mib = 32\nport = 4000\n'; } >"$work/bad.toml"
wsos_bundle "$work/bad.img" --rootfs "$work/rootfs" --manifest "$work/bad.toml" >/dev/null
for r in next bad; do ssh-keygen -q -Y sign -f "$keys/release" -n wsos-release "$work/$r.img" </dev/null; done

port=$((HOST_PORT + 20))
for d in data db rel; do
    python3 -I tools/nbd-faults.py "$port" "$work/$d.img" "$work/$d.faults" >"$work/nbd-$d.log" 2>&1 &
    disks+=($!)
    declare "$d"=nbd://127.0.0.1:$port
    port=$((port + 1))
    for _ in {1..300}; do grep -q "nbd-faults: ready" "$work/nbd-$d.log" && break; sleep .1; done
    grep -q "nbd-faults: ready" "$work/nbd-$d.log" || { echo "FAIL save-faults: nbd-faults: $(tail -n1 "$work/nbd-$d.log")" >&2; exit 1; }
done
break_disk() { echo write >"$work/$1.faults"; }
fix_disk() { rm -f "$work/$1.faults"; }

export WSOS_SSH_DIR=$keys ROOTFS=$work/rootfs SECRETS=$secrets MANIFEST=$work/image.toml MEMORY=1G TIMEOUT=300 \
    FEATURES=short-trial,restore-pause-test DATA_DISK=$data
# Пустые диски ядро разбирает по порядку: /data, /db, под выпуски — последний;
# а диск из RELEASE_DISK стоит перед диском из FILES_DISK.
export RELEASE_DISK=$db FILES_DISK=$rel
img=$work/wsos.img
OUT=$img tools/build.sh >"$work/build.txt" 2>&1 || { tail -20 "$work/build.txt" >&2; exit 1; }
console() {
    timeout 120 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@"
}
retry() {
    local n=$1
    shift
    for ((i = 0; i < n; i++)); do
        "$@" && return 0
        sleep 1
    done
    return 1
}
shown() { grep -a "boot:\|release:\|db:\|volume:\|saved " "$log" | tail -20; }
n=0
boot() {
    [[ $n == 0 ]] || cp "$log" "$work/boot$n.log"
    n=$((n + 1))
    start_server save-faults "$img"
    trap cleanup EXIT
    wait_log "saved [0-9]* db=0 dbfs=0 data=0 datafs=0 bad=9;" 90 || fail "программа не пишет: $(shown)"
}
gone() { ! kill -0 "$qemu" 2>/dev/null; }
# Круги программы, начиная с первого, где отказ виден: круг, начатый до него,
# не в счёт, а COM1 загруженной машины отстаёт на секунды.
rounds() { grep -a "saved [0-9]* db=.* bad=[0-9]*;" "$log" || true; }
faulty() { rounds | sed -n "/$1/,\$p"; }
enough() { (($(faulty "$1" | wc -l) >= 8)); }
during() { # ОБРАЗЕЦ отказа
    retry 90 enough "$1" || true
    faulty "$1"
}

boot
log_has "db: virtio-blk 00:03.0: .*mounted on /db" || fail "/db не на своём диске: $(shown)"
break_disk db
bad_db=" db=[1-9][0-9]* dbfs=[1-9][0-9]* data=0 datafs=0 "
lines=$(during "$bad_db")
fix_disk db
[[ $(wc -l <<<"$lines") -ge 5 ]] || fail "мало кругов при отказе /db: $lines"
grep -v "$bad_db" <<<"$lines" && fail "отказ /db скрыт или достался /data"
echo "ok   /db не пишет: fsync и syncfs на /db — ошибка, на /data — успех ($(wc -l <<<"$lines") кругов)"

break_disk data
bad_data=" db=0 dbfs=0 data=[1-9][0-9]* datafs=[1-9][0-9]* "
lines=$(during "$bad_data")
out=$(console boot confirm </dev/null) && fail "boot confirm при отказе тома: $out"
grep -q "boot NOT confirmed: the volume did not save it" <<<"$out" || fail "boot confirm: $out"
fix_disk data
[[ $(wc -l <<<"$lines") -ge 5 ]] || fail "мало кругов при отказе /data: $lines"
grep -v "$bad_data" <<<"$lines" && fail "отказ /data скрыт или достался /db"
out=$(console boot confirm </dev/null) || fail "boot confirm на исправном томе: $out"
log_has "dsync landed=1 lost=" || fail "ни одна запись с O_DSYNC не попала в файл при отказе тома"
writes=$(grep -a "dsync landed=1 lost=" "$log")
grep "lost=1" <<<"$writes" && fail "запись с O_DSYNC успешна, хотя том её не сохранил"
echo "ok   подмена дескриптора посреди записи не отменяет O_DSYNC ($(wc -l <<<"$writes") записей)"
echo "ok   /data не пишет: ошибка только на /data; boot confirm — отказ, затем удача"

# Проба и её удержание — в одном заголовке. Он лёг на диск, а диск ответил
# ошибкой: команда отказывает, и диск получает прежний заголовок — без пробы
# (байт 17 — пробный слот, 255 — пробы нет).
no_trial() { [[ $(od -An -tu1 -j17 -N1 "$work/rel.img" | tr -d ' ') == 255 ]]; }
no_trial || fail "проба на диске до первого выпуска"
echo trial >"$work/rel.faults"
out=$(cat "$work/next.img.sig" "$work/next.img" | console release set --hold 2>&1) && fail "release set --hold при отказе заголовка: $out"
grep -q "write error" <<<"$out" || fail "release set --hold: $out"
grep -q "trial held" <<<"$out" && fail "отказ обещает удержание: $out"
out=$(console release </dev/null)
grep -q "trial armed\|trial held" <<<"$out" && fail "после отказа проба назначена: $out"
retry 60 no_trial || fail "на диске осталась проба, о которой сказано «не записана»: $(shown)"
fix_disk rel
echo "ok   release set --hold: диск не принял заголовок — ни пробы, ни удержания"

out=$(cat "$work/next.img.sig" "$work/next.img" | console release set) || fail "release set: $out"
out=$(console reboot </dev/null) || fail "reboot: $out"
grep -q "WARNING" <<<"$out" && fail "предупреждение на исправных дисках: $out"
retry 60 gone || fail "после reboot QEMU не остановился"
boot
break_disk data
wait_log "trial release not confirmed automatically: not saved: /data" 90 || fail "проба не ждёт тома: $(shown)"
sleep 8
log_lacks "confirmed: it is in effect" || fail "проба подтверждена при отказе тома"
out=$(console release </dev/null)
grep -q "^running: slot A (trial boot" <<<"$out" || fail "проба не идёт: $out"
break_disk rel
fix_disk data
wait_log "release in slot A not confirmed: release disk: write error" 60 || fail "проба не сказала о диске выпусков: $(shown)"
out=$(console release confirm </dev/null) && fail "release confirm при отказе диска выпусков: $out"
grep -q "not confirmed: release disk: write error" <<<"$out" || fail "release confirm: $out"
log_lacks "confirmed: it is in effect" || fail "проба подтверждена при отказе диска выпусков"
fix_disk rel
wait_log "confirmed: it is in effect" 60 || fail "проба не подтверждена на исправных дисках: $(shown)"
wait_log "boot: boot confirmed" 20 || fail "загрузка не подтверждена: $(shown)"
echo "ok   проба ждёт, пока том или диск выпусков не пишет, и подтверждается, когда они исправны"

out=$(cat "$work/bad.img.sig" "$work/bad.img" | console release set) || fail "release set: $out"
console reboot </dev/null >/dev/null || fail "reboot"
retry 60 gone || fail "после reboot QEMU не остановился"
boot
break_disk rel
wait_log "the cancelled trial is not saved yet" 120 || fail "отмена не замечена: $(shown)"
fix_disk rel
retry 120 gone || fail "после отмены QEMU не остановился: $(shown)"
boot
out=$(console release </dev/null)
grep -q "^running: slot A" <<<"$out" && ! grep -q "trial boot" <<<"$out" || fail "после отмены: $out"
log_lacks "bad\[[0-9]*\]: start" || fail "отменённый выпуск запущен снова"
echo "ok   отмена пробы, которую диск не принял сразу, записана до перезагрузки"
console volume export </dev/null >"$work/early.tar" || fail "volume export"

out=$(console volume snapshot early </dev/null) || fail "volume snapshot: $out"
late=$(cut -d' ' -f1,2 "$keys/release.pub")
out=$(console "key add role=deploy expires=never $late after-snapshot" </dev/null) || fail "key add: $out"
starts=$(grep -a "app\[[0-9]*\]: start " "$log" | tail -1 | sed -n 's/.*start \([0-9]*\);.*/\1/p')
console volume restore early </dev/null >"$work/restore.txt" 2>&1 &
restore=$!
wait_log "test: the files are about to be replaced" 90 || fail "возврат не дошёл до подмены: $(cat "$work/restore.txt") $(shown)"
break_disk data
wait "$restore" && fail "возврат на неисправный том удался: $(cat "$work/restore.txt")"
grep -q "the old files are in place" "$work/restore.txt" || fail "volume restore: $(cat "$work/restore.txt")"
retry 90 gone || fail "после возврата QEMU не остановился"
fix_disk data
boot
now=$(grep -a "app\[[0-9]*\]: start " "$log" | tail -1 | sed -n 's/.*start \([0-9]*\);.*/\1/p')
[[ $now == $((starts + 1)) ]] || fail "после неудачного возврата файлы не прежние: запусков $now, было $starts"
grep -q "after-snapshot" <<<"$(console keys </dev/null)" || fail "служебные записи не прежние: $(console keys </dev/null)"
echo "ok   возврат к снимку не записался: файлы и служебные записи прежние"

# Суперблок с подменой лёг на диск, а ответа о нём нет.
console volume import --replace <"$work/early.tar" >"$work/import.txt" 2>&1 &
import=$!
wait_log "test: the files are about to be replaced" 90 || fail "загрузка не дошла до подмены: $(cat "$work/import.txt") $(shown)"
echo late >"$work/data.faults"
wait "$import" && fail "загрузка без ответа диска удалась: $(cat "$work/import.txt")"
grep -q "may find the old files or the new ones" "$work/import.txt" || fail "volume import: $(cat "$work/import.txt")"
grep -q "old files are in place" "$work/import.txt" && fail "обещаны прежние файлы: $(cat "$work/import.txt")"
kept=$(grep -o 'before-[0-9-]*' "$work/import.txt" | head -1)
retry 90 gone || fail "после загрузки QEMU не остановился"
fix_disk data
boot
new=$(grep -a "app\[[0-9]*\]: start " "$log" | tail -1 | sed -n 's/.*start \([0-9]*\);.*/\1/p')
[[ $new == $((starts + 1)) ]] || fail "на диске не то состояние, что записано: запусков $new, в архиве $starts"
grep -q "^$kept " <<<"$(console volume snapshots </dev/null)" || fail "нет снимка $kept"
echo "ok   диск не ответил на подмену: команда этого не скрыла, прежние файлы — в снимке"

# Предыдущая остановка считается сбоем: отметку о ней том не записал.
crashes() { console boot </dev/null | sed -n 's/^crashed boots in the last hour: \([0-9]*\) .*/\1/p'; }
before=$(crashes)
break_disk db
sleep 1
out=$(console reboot </dev/null) || fail "reboot: $out"
grep -q "WARNING: not saved: /db (error" <<<"$out" || fail "reboot молчит о /db: $out"
retry 90 gone || fail "после reboot QEMU не остановился"
grep -aq "the last writes are lost, not saved: /db" "$log" || fail "остановка молчит о /db: $(shown)"
fix_disk db
boot
out=$(console boot </dev/null)
[[ -n $before && $(crashes) == "$before" ]] || fail "намеренная остановка посчитана сбоем (было $before): $out"
echo "ok   остановка с неисправным /db: предупреждение в ответе и запись в журнале"

off
cp "$log" "$work/boot$n.log"
no_panic "$work"/boot*.log || fail "ошибка в логе ядра"
rm -rf "$work"
echo "ok   save-faults"
