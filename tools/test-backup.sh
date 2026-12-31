#!/usr/bin/env bash
# Снимки, выгрузка и загрузка тома (этап 16) и процедура «машина умерла»
# в QEMU:
#   - снимок не меняется, пока SQLite пишет дальше; выгрузка под нагрузкой —
#     согласованный архив: integrity_check чист, подтверждённое до неё на месте;
#   - wsos data: файл и строка таблицы SQLite из снимка;
#   - wsos sql --db: запрос к копии базы из снимка, запись — отказ;
#   - новая машина с пустым диском: загрузка выгрузки, те же данные;
#   - оборванный архив и непустой том без --replace данных не трогают;
#   - файл, появившийся во время загрузки без --replace, остаётся;
#   - возврат к снимку, который сделала загрузка;
#   - ключ role=deploy тома не читает;
#   - «потерян доступ по SSH»: образ с другим ключом на прежних дисках —
#     данные на месте.
#   DATA_BUS — как в tools/test-volume.sh
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip backup: нет $BUN"; exit 0; }
source tools/env.sh
source tools/log.sh
mkdir -p out
work=$(mktemp -d out/test-backup.XXXXXX)
keys=$(mktemp -d)
export HOST_PORT=${HOST_PORT:-19780}
port=$HOST_PORT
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
    rm -f "${keys:?}"/{host_ed25519,client,deploy,second}{,.pub} "${keys:?}/authorized_keys"
    rmdir "${keys:?}"
}
trap cleanup EXIT
fail() {
    echo "FAIL backup: $*, лог: $log" >&2
    exit 1
}

for key in host_ed25519 client deploy second; do
    ssh-keygen -q -t ed25519 -N '' -f "$keys/$key"
done
image() { # image ФАЙЛ КЛЮЧ — образ, в который пускает ключ
    mkdir -p "$work/config/ssh"
    python3 -I tools/ssh-keys.py host-seed "$keys/host_ed25519" >"$work/config/ssh/host_ed25519"
    cp "$keys/$2.pub" "$keys/authorized_keys"
    WSOS_SSH_DIR="$keys" WSOS_TEST_ROUTES=1 OUT="$1" ROOTFS="$rootfs" \
        MANIFEST=manifests/volume.toml SECRETS="$work/config" tools/build.sh >"$work/build.log" 2>&1 ||
        { tail -30 "$work/build.log" >&2; exit 1; }
}
export FIRMWARE=${FIRMWARE:-bios}
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
image "$work/wsos.img" client

boot() { # boot ИМЯ ДИСК [ОБРАЗ]
    log=$work/$1.log
    MACHINE=q35 MEMORY=2G CPU=max APP_PORT=3000 IMG="${3:-$work/wsos.img}" DISK= RELEASE_DISK= \
        DATA_DISK="$2" tools/qemu.sh </dev/null >"$log" 2>&1 &
    vm=$!
    marker 'volume app listening'
}
marker() {
    for ((i = 0; i < 900; i++)); do
        grep -aq -- "$1" "$log" 2>/dev/null && return
        kill -0 "$vm" 2>/dev/null || break
        sleep .2
    done
    fail "нет строки '$1'"
}
# Загрузка и возврат перезагружают машину; QEMU с -no-reboot выходит.
halted() {
    for ((i = 0; i < 300; i++)); do
        kill -0 "$vm" 2>/dev/null || { vm=; return; }
        sleep .2
    done
    fail "машина не перезагрузилась"
}
key=client
console() {
    timeout "${limit:-120}" ssh -F /dev/null -p "$((port + 1))" -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes \
        -o IdentitiesOnly=yes -i "$keys/$key" wsos@127.0.0.1 "$@"
}
app() { curl --silent --show-error --fail-with-body --max-time "${2:-60}" "http://127.0.0.1:$((port + 2))$1"; }
rows() { # rows АРХИВ ОТ ДО — integrity_check и строк с k в [ОТ, ДО]
    rm -rf "$work/x"
    mkdir "$work/x"
    tar -xf "$1" -C "$work/x"
    python3 -I - "$work/x/.apps/app/app.db" "$2" "$3" <<'EOF'
import sqlite3
import sys

db = sqlite3.connect(sys.argv[1])
print(
    db.execute("PRAGMA integrity_check").fetchone()[0],
    db.execute("SELECT count(*) FROM t WHERE k BETWEEN ? AND ?", sys.argv[2:]).fetchone()[0],
)
EOF
}

# --- Первая машина -------------------------------------------------------------
truncate -s 256M "$work/a.img"
boot a1 "$work/a.img"
app /init >/dev/null || fail "/init"
for k in $(seq 1 50); do app "/insert?k=$k" >/dev/null || fail "вставка $k"; done
app "/file?name=config.json&data=v1" >/dev/null
out=$(console volume snapshot base </dev/null) || fail "volume snapshot: $out"
for k in $(seq 51 80); do app "/insert?k=$k" >/dev/null || fail "вставка $k"; done
app "/file?name=config.json&data=v2" >/dev/null
[[ $(console volume get .apps/app/config.json </dev/null) == v2 ]] || fail "volume get"
[[ $(console volume get /data/.apps/app/config.json base </dev/null) == v1 ]] || fail "volume get из снимка"
grep -Eq '^0[0-7]{3} +[0-9]+ app\.db$' <<<"$(console volume ls .apps/app </dev/null)" || fail "volume ls"
console volume ls / base </dev/null >/dev/null && fail "volume ls вне тома"
grep -q '^base ' <<<"$(console volume snapshots </dev/null)" || fail "volume snapshots"
# Просмотр: файл и строка таблицы одной командой.
wsos() {
    WSOS_SSH_KEY="$keys/$key" WSOS_SSH_PORT=$((port + 1)) WSOS_SSH_INSECURE=1 \
        timeout 120 tools/wsos "$@" </dev/null
}
[[ $(wsos data wsos@127.0.0.1 app /data/config.json) == v2 ]] || fail "wsos data: файл"
out=$(wsos data wsos@127.0.0.1 app app.db) && grep -Eq '^t +80 rows +k' <<<"$out" || fail "wsos data: таблицы: $out"
out=$(wsos data wsos@127.0.0.1 app app.db --table t --row 77) && grep -qx 'k: 77' <<<"$out" || fail "wsos data: строка: $out"
out=$(wsos data wsos@127.0.0.1 app app.db --snapshot base) && grep -Eq '^t +50 rows' <<<"$out" || fail "wsos data из снимка: $out"
# Запрос: база с её журналом из снимка, выполняет Python на этой машине.
out=$(wsos sql wsos@127.0.0.1 app --db /data/app.db "SELECT count(*) n, max(k) FROM t") && [[ $out == $'n\tmax(k)\n80\t80' ]] || fail "wsos sql --db: $out"
out=$(wsos sql wsos@127.0.0.1 app --db app.db "SELECT count(*) n FROM t" --snapshot base) && [[ $out == $'n\n50' ]] || fail "wsos sql --db из снимка: $out"
out=$(wsos sql wsos@127.0.0.1 app --db app.db "DELETE FROM t" 2>&1) && fail "wsos sql --db: запись прошла"
grep -q "may only read" <<<"$out" || fail "wsos sql --db: запись: $out"
out=$(wsos sql wsos@127.0.0.1 app --db config.json "SELECT 1" 2>&1) && fail "wsos sql --db: не база"
grep -q "not an SQLite database" <<<"$out" || fail "wsos sql --db: не база: $out"
[[ $(wsos data wsos@127.0.0.1 app app.db --table t --row 80) == *'k: 80'* ]] || fail "wsos sql --db изменил базу"
grep -q '^view-' <<<"$(console volume snapshots </dev/null)" && fail "wsos data или sql не убрала свой снимок"
console volume snapshot base </dev/null >/dev/null && fail "второй снимок с тем же именем"
console volume snapshot tmp-x </dev/null >/dev/null && fail "имя временного снимка"

app "/burst?from=1000" >/dev/null
marker 'burst acked 1050'
acked=$(log_last "burst acked [0-9]*" | awk '{print $3}')
console volume export </dev/null >"$work/data.tar" || fail "volume export под нагрузкой"
got=$(rows "$work/data.tar" 1 80) || fail "выгрузка не читается"
read -r check n <<<"$got"
[[ $check == ok && $n == 80 ]] || fail "выгрузка: integrity_check $check, строк 1..80: $n"
got=$(rows "$work/data.tar" 1000 "$acked") || fail "выгрузка не читается"
read -r _ n <<<"$got"
((n == acked - 999)) || fail "в выгрузке строк 1000..$acked: $n"
[[ $(cat "$work/x/.apps/app/config.json") == v2 ]] || fail "config.json в выгрузке"
[[ -e $work/x/.wsos ]] && fail "служебные файлы ядра выгружены без --system"
console volume export base </dev/null >"$work/base.tar" || fail "volume export base"
got=$(rows "$work/base.tar" 1 100000) || fail "выгрузка не читается"
read -r check n <<<"$got"
[[ $check == ok && $n == 50 ]] || fail "снимок base: integrity_check $check, строк $n, ждали 50"
grep -q '^tmp-' <<<"$(console volume snapshots </dev/null)" && fail "временный снимок остался"
app /healthz >/dev/null 2>&1 || true
echo "ok   снимок base неизменен, выгрузка под нагрузкой согласована (подтверждено 1000..$acked)"

# Оборванная выгрузка удаляет временный снимок сама.
console volume export </dev/null 2>/dev/null | head -c 1000 >/dev/null || true
for ((i = 0; i < 50; i++)); do
    grep -q '^tmp-' <<<"$(console volume snapshots </dev/null)" || break
    sleep .5
done
((i < 50)) || fail "временный снимок оборванной выгрузки остался"

# Ключ выкатки тома не читает.
out=$(console "key add role=deploy expires=never $(cat "$keys/deploy.pub")" </dev/null) || fail "key add: $out"
key=deploy
for command in 'volume export' 'volume get .apps/app/app.db' 'volume ls' 'volume snapshots' 'volume drop base'; do
    console "$command" </dev/null >/dev/null && fail "role=deploy: $command разрешена"
done
out=$(wsos sql wsos@127.0.0.1 app --db app.db "SELECT 1" 2>&1) && fail "wsos sql --db: ключ выкатки прочёл базу"
grep -q "code: denied" <<<"$out" || fail "wsos sql --db: ключ выкатки: $out"
key=client
console volume export --system </dev/null >"$work/system.tar" || fail "volume export --system"
grep -qx '.wsos/keys' <<<"$(tar -tf "$work/system.tar")" || fail "нет .wsos/keys в выгрузке --system"
echo "ok   role=deploy не читает том; --system выгружает служебные файлы"

# --- «Машина умерла»: новая, с пустым диском -----------------------------------
stop
started=$SECONDS
truncate -s 256M "$work/b.img"
boot b1 "$work/b.img"
out=$(head -c 200000 "$work/data.tar" | console volume import) && fail "оборванный архив принят новой машиной"
! grep -q -- '--replace' <<<"$out" || fail "новая машина считает себя непустой: $out"
# Пока идёт загрузка на пустой том, программа заводит свой файл.
rm -f "$work/kept"
{ head -c 200000 "$work/data.tar"
    for ((i = 0; i < 300; i++)); do [[ -e $work/kept ]] && break; sleep .2; done
    tail -c +200001 "$work/data.tar"; } | console volume import >"$work/slow.txt" 2>&1 &
slow=$!
sleep 3
app /init >/dev/null || fail "/init на новой машине"
app "/insert?k=5555" >/dev/null || fail "вставка во время загрузки"
touch "$work/kept"
wait "$slow" && fail "загрузка без --replace заменила появившиеся файлы: $(cat "$work/slow.txt")"
grep -q "is not empty.*the old files are in place" "$work/slow.txt" || fail "загрузка на занятый том: $(cat "$work/slow.txt")"
halted
boot b1a "$work/b.img"
[[ $(app '/count?from=5555&to=5555') == 1 ]] || fail "файл, появившийся за время загрузки, пропал"
echo "ok   загрузка без --replace не трогает файлы, появившиеся за её время"
out=$(console volume import <"$work/system.tar") && fail "загрузка в непустой том без --replace"
grep -q -- '--replace' <<<"$out" || fail "отказ без причины: $out"
out=$(head -c 200000 "$work/system.tar" | console volume import --replace) && fail "оборванный архив принят"
grep -q 'cut short' <<<"$out" || fail "оборванный архив: $out"
app "/insert?k=7777" >/dev/null || fail "программа не работает после отказа"
# Служебные файлы архива — только с --system (аудит 2026-12-14, п. 3.1).
out=$(console volume import --replace <"$work/system.tar") && fail "служебные файлы приняты без --system"
grep -q -- '--system' <<<"$out" || fail "отказ без --system без причины: $out"
out=$(console volume import --replace --keys <"$work/system.tar") && fail "--keys принят без --system"
out=$(console volume import --replace --system --keys <"$work/system.tar") || fail "volume import: $out"
grep -q "login key add role=deploy .*$(ssh-keygen -lf "$keys/deploy.pub" | cut -d' ' -f2)" <<<"$out" || fail "о добавленном ключе не сказано: $out"
before=$(sed -n 's/.*snapshot \(before-[0-9-]*\)$/\1/p' <<<"$out")
[[ -n $before ]] || fail "нет снимка прежних файлов: $out"
halted
boot b2 "$work/b.img"
[[ $(app /check) == ok ]] || fail "integrity_check на новой машине"
[[ $(app '/count?from=1&to=80') == 80 ]] || fail "строки 1..80 на новой машине: $(app '/count?from=1&to=80')"
n=$(app "/count?from=1000&to=$acked")
((n == acked - 999)) || fail "строк 1000..$acked на новой машине: $n"
[[ $(app '/count?from=7777&to=7777') == 0 ]] || fail "осталась строка прежнего тома"
[[ $(app '/read?name=config.json') == v2 ]] || fail "config.json на новой машине"
# Ключ, добавленный с консоли, переехал с --keys.
key=deploy
console version </dev/null >/dev/null || fail "ключ из .wsos/keys не действует"
key=client
echo "ok   новая машина: данные и ключи консоли на месте, от запуска до ответа $((SECONDS - started)) с"

# --- Возврат к снимку ----------------------------------------------------------
app "/insert?k=8888" >/dev/null
out=$(console volume restore "$before" </dev/null) || fail "volume restore: $out"
halted
boot b3 "$work/b.img"
[[ $(app '/count?from=7777&to=7777') == 1 ]] || fail "restore: нет строки снимка"
[[ $(app '/count?from=1&to=80') == 0 ]] || fail "restore: остались строки загрузки"
used=$(console volume snapshots </dev/null | grep -c '^before-')
((used == 2)) || fail "снимков before-: $used, ждали 2"
# От снимка идут нынешние файлы и те, что были до возврата.
out=$(console volume drop "$before" </dev/null) && fail "удалён снимок, от которого идут два состояния"
grep -q "drop the newer one first" <<<"$out" || fail "volume drop: $out"
left=$(console volume snapshots </dev/null | grep -o '^before-[0-9-]*' | grep -vxF "$before")
grep -Eq ' app\.db$' <<<"$(console volume ls .apps/app "$left" </dev/null)" || fail "в снимке $left нет прежних файлов"
console volume drop "$left" </dev/null >/dev/null || fail "volume drop $left"
console volume drop "$before" </dev/null >/dev/null || fail "volume drop"
console volume drop "$before" </dev/null >/dev/null && fail "снимок удалён дважды"
echo "ok   возврат к снимку $before, нынешние файлы — в новом снимке"

# --- Выгрузка до частных /data: файлы — в корне тома --------------------------
# Программа видит свой /data как /data/.apps/ИМЯ; выгрузка без .apps
# раскладывается при загрузке: файлы — основной программе (app).
# Источник — выгрузка снимка base (config.json там v1).
rm -rf "$work/legacy" "$work/base" && mkdir -p "$work/legacy" "$work/base"
tar -xf "$work/base.tar" -C "$work/base"
cp "$work/base/.apps/app/app.db" "$work/base/.apps/app/config.json" "$work/legacy/"
tar --format=ustar -C "$work/legacy" -cf "$work/legacy.tar" app.db config.json
out=$(console volume import --replace <"$work/legacy.tar") || fail "загрузка прежней раскладки: $out"
halted
boot b4 "$work/b.img"
grep -Eq ' config\.json$' <<<"$(console volume ls .apps/app </dev/null)" || fail "config.json не перенесён в .apps/app"
grep -Eq ' (app\.db|config\.json)$' <<<"$(console volume ls </dev/null)" && fail "файлы остались в корне тома"
[[ $(app /check) == ok ]] || fail "integrity_check после прежней раскладки"
[[ $(app '/read?name=config.json') == v1 ]] || fail "config.json после прежней раскладки: $(app '/read?name=config.json')"
grep -q "/data/config.json moved to /data/.apps/app/config.json" "$work"/b*.log || fail "нет строки о переносе в логе"
echo "ok   выгрузка прежней раскладки разложена по областям программ"

# --- Имён больше, чем программы могут создать сверх тома (8192) ---------------
# Копия тома, где их столько, обязана вернуться: и архивом, и снимком.
python3 -I - "$work/legacy.tar" "$work/many.tar" <<'EOF'
import io
import shutil
import sys
import tarfile

shutil.copy(sys.argv[1], sys.argv[2])
with tarfile.open(sys.argv[2], "a", format=tarfile.USTAR_FORMAT) as tar:
    for i in range(9000):
        entry = tarfile.TarInfo(f"many/d{i // 100}/f{i}")
        # Пустые: важно число имён.
        body = b"last" if i == 8999 else b""
        entry.size = len(body)
        tar.addfile(entry, io.BytesIO(body))
EOF
stop
truncate -s 1G "$work/c.img" # на фиксацию оценка просит до 32 КиБ на файл
boot c1 "$work/c.img"
limit=600 # эмулятор на занятом компьютере загружает столько файлов больше трёх минут
many() { console volume ls ".apps/app/many/d$1" </dev/null | grep -Ec ' f[0-9]+$' || true; }
out=$(console volume import --replace <"$work/many.tar") || fail "архив из 9000 файлов: $out"
halted
boot c2 "$work/c.img"
[[ $(many 0) == 100 && $(many 89) == 100 ]] || fail "файлы архива из 9000: $(many 0), $(many 89)"
[[ $(app '/read?name=many/d89/f8999') == last ]] || fail "последний файл из 9000"
console volume snapshot many </dev/null >/dev/null || fail "снимок тома из 9000 файлов"
out=$(console volume import --replace <"$work/legacy.tar") || fail "загрузка поверх 9000 файлов: $out"
halted
boot c3 "$work/c.img"
[[ $(many 0) == 0 ]] || fail "файлы прежнего тома остались"
out=$(console volume restore many </dev/null) || fail "возврат к снимку из 9000 файлов: $out"
halted
boot c4 "$work/c.img"
[[ $(many 0) == 100 && $(app '/read?name=many/d89/f8999') == last ]] || fail "файлы снимка из 9000"
app '/file?name=new.json&data=v3' >/dev/null || fail "запись после возврата"
[[ $(app /check) == ok ]] || fail "integrity_check после возврата"
out=$(console volume scrub </dev/null)
grep -q "repaired 0 blocks" <<<"$out" || fail "проверка тома после возврата: $out"
log_lacks "belonged to nothing" || fail "после возврата на томе лишние блоки"
limit=
echo "ok   том из 9000 файлов возвращается архивом и снимком"

# --- Архив без --keys --------------------------------------------------------
# Ключ, добавленный с консоли прежней машины, он не приносит.
stop
truncate -s 256M "$work/k.img"
boot k1 "$work/k.img"
key=client
out=$(console volume import --replace --system <"$work/system.tar") || fail "volume import --system: $out"
grep -q "login key add" <<<"$out" && fail "ключ из архива добавлен без --keys: $out"
halted
boot k2 "$work/k.img"
[[ $(app '/count?from=1&to=80') == 80 ]] || fail "данные архива без --keys"
key=deploy
console version </dev/null >/dev/null 2>&1 && fail "ключ из архива действует без --keys"
echo "ok   архив без --keys: данные на месте, ключ входа не добавлен"

# --- «Потерян доступ по SSH»: образ с новым ключом на прежнем диске ------------
stop
image "$work/second.img" second
key=client
boot a2 "$work/a.img" "$work/second.img"
console version </dev/null >/dev/null 2>&1 && fail "прежний ключ образа ещё действует"
key=second
console version </dev/null >/dev/null || fail "новый ключ не действует"
[[ $(app /check) == ok && $(app '/count?from=1&to=80') == 80 ]] || fail "данные после смены образа"
grep -q '^base ' <<<"$(console volume snapshots </dev/null)" || fail "снимок после смены образа"
echo "ok   образ с новым ключом: прежний не пускает, данные и снимки на месте"

no_panic "$work"/*.log || fail "ошибка в логе ядра"
true
