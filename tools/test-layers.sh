#!/usr/bin/env bash
# Выкатка без перезаливки базы и ключ выкатки (этап 15) в QEMU:
#   - образ со слоем базы (BASE: /bin/hello) и слоем приложения поверх; база
#     проверена по SHA-256 при загрузке и видна в `release`;
#   - ключ с role=deploy: release — да, keys — отказ (и запись в журнале),
#     reboot — только когда следующая загрузка пойдёт с другого выпуска;
#   - tools/wsos deploy этим ключом: выпуск ссылается на ту же базу и
#     заливается без неё — ядро дописывает базу в слот из памяти; после
#     перезагрузки программа выпуска (/bin/hello из базы) работает;
#   - выпуск с другой базой без неё — отказ; с испорченной базой — отказ;
#     с правильной — записан;
#   - база лежит в конце слота: выпуск с той же базой в тот же слот пишется
#     без неё, загрузка читает её оттуда;
#   - состав: `release components` образа и выпуска, wsos audit против подставной
#     базы (tools/osv-mock.py) находит старое в базе и в приложении, после
#     выпуска с новой базой — нет, а без ответа базы — код 2, не «чисто»;
#   - release rollback: отмена непробованного выпуска; после подтверждения
#     нового — проба прежнего из другого слота.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
source tools/qemu-server.sh

cargo build -q -p wsos-userland --target x86_64-unknown-none --release --target-dir "$WSOS_TARGET_DIR"
hello=$WSOS_TARGET_DIR/x86_64-unknown-none/release/hello

work=out/test-layers
secrets=$work/secrets
keys=$work/ssh
rm -rf "$work" out/test-layers.log.boot*
mkdir -p "$secrets/audit" "$secrets/release" "$keys" "$work/base/bin" "$work/base/etc" "$work/app/etc" "$work/base2/bin" "$work/v2app"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C owner -f "$keys/client"
ssh-keygen -q -t ed25519 -N "" -C ci -f "$keys/ci"
ssh-keygen -q -t ed25519 -N "" -C ops -f "$keys/ops"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
python3 -c 'import secrets; print(secrets.token_hex(32))' >"$secrets/audit/key"
ssh-keygen -q -t ed25519 -N "" -C release -f "$work/release"
cp "$work/release.pub" "$secrets/release/ed25519.pub"
echo "test-1 testing" >"$secrets/release/target"
truncate -s 160M "$work/data.img"
truncate -s 160M "$work/releases.img"

cp "$hello" "$work/base/bin/hello"
echo base >"$work/base/etc/marker"
echo factory >"$work/app/etc/marker"
# Другая база: тот же hello и лишний файл.
cp "$hello" "$work/base2/bin/hello"
head -c 100000 /dev/urandom >"$work/base2/bin/blob"
echo v2 >"$work/v2app/version"
printf 'components 1\nbase Alpine:v3.24 openssl 3.5.0-r0\nbase ? bin/hello -\n' >"$work/base.components"
printf 'components 1\nbase Alpine:v3.24 openssl 3.5.9-r0\n' >"$work/base2.components"
mkdir -p "$work/v2app/node_modules/old-thing"
echo '{"name":"old-thing","version":"1.0.0"}' >"$work/v2app/node_modules/old-thing/package.json"
for name in factory v2 v3; do
    cat >"$work/$name.toml" <<EOF
volume = true
release_target = ["testing"]
audit = true

[program.$name]
command = ["/bin/hello"]
profile = "unrestricted"
restart = false
EOF
done

export ROOTFS=$work/app BASE=$work/base SECRETS=$secrets MANIFEST=$work/factory.toml MEMORY=1G TIMEOUT=300 \
    DATA_DISK=$work/data.img RELEASE_DISK=$work/releases.img
osv_port=$((HOST_PORT + 50))
python3 -I tools/osv-mock.py "$osv_port" "$work/osv.log" &
osv=$!
trap 'kill $osv $qemu 2>/dev/null || true; wait $osv $qemu 2>/dev/null || true' EXIT
audit() { # audit КОД [КЛЮЧИ] — вывод в $out
    local want=$1 code=0
    shift
    out=$(WSOS_OSV_URL=${OSV_URL:-http://127.0.0.1:$osv_port} WSOS_SSH_KEY=$keys/ci WSOS_SSH_PORT=$((HOST_PORT + 1)) \
        WSOS_SSH_INSECURE=1 tools/wsos audit "$@" 2>&1) || code=$?
    [[ $code == "$want" ]] || fail "wsos audit $*: код $code вместо $want: $out"
}
ssh_base=(-F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
    -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes)
console() { timeout 120 ssh "${ssh_base[@]}" -i "$keys/client" wsos@127.0.0.1 "$@"; }
ops() { timeout 120 ssh "${ssh_base[@]}" -i "$keys/ops" wsos@127.0.0.1 "$@"; }
ci() { timeout 120 ssh "${ssh_base[@]}" -i "$keys/ci" wsos@127.0.0.1 "$@"; }
retry() {
    local n=$1
    shift
    for ((i = 0; i < n; i++)); do
        "$@" && return 0
        sleep 1
    done
    return 1
}
wait_log() { retry "$2" grep -aq "$1" "$log"; }
n=0
boot() {
    if [[ -n ${qemu:-} ]]; then
        kill $qemu 2>/dev/null || true
        wait $qemu 2>/dev/null || true
        cp "$log" "$log.boot$n"
    fi
    n=$((n + 1))
    start_server layers
}
reboot() {
    out=$(console reboot </dev/null) || fail "reboot: $out"
    retry 30 bash -c "! kill -0 $qemu 2>/dev/null" || fail "после reboot QEMU не остановился"
    boot
}
runs() { wait_log "user: $1\[[0-9]*\]: \(exited with code\|started at\)" 60; }
sign() {
    rm -f "$1.sig"
    ssh-keygen -q -Y sign -f "$work/release" -n wsos-release "$1" </dev/null
}

boot
wait_log "bundle: base [0-9a-f]\{12\}: [0-9]* KiB, SHA-256 ok" 30 || fail "база образа не проверена: $(grep -a bundle "$log")"
runs factory || fail "программа образа (/bin/hello из базы) не запущена"
out=$(console release </dev/null)
grep -q "^base [0-9a-f]\{12\} [0-9]* KiB in memory" <<<"$out" || fail "release: $out"
echo "ok   образ: база проверена по SHA-256, программа из базы запущена"
out=$(console release components </dev/null) || fail "release components: $out"
[[ $out == "$(cat "$work/base.components")" ]] || fail "состав образа: $out"

out=$(console key add "role=deploy expires=never $(cat "$keys/ci.pub")" </dev/null) || fail "key add role=deploy: $out"
grep -q "^key add role=deploy SHA256:" <<<"$out" || fail "key add: $out"
out=$(ci release </dev/null) || fail "ключ выкатки: release: $out"
out=$(ci keys </dev/null) && fail "ключ выкатки: keys принят: $out"
grep -q "no right to this command (role=deploy)" <<<"$out" || fail "ключ выкатки: keys: $out"
out=$(ci secret set factory x </dev/null) && fail "ключ выкатки: secret set принят: $out"
wait_log "audit: [0-9]* [0-9]* [0-9]* ssh-denied session=[0-9]* SHA256:[^ ]* keys" 10 || fail "отказ не в журнале"
out=$(ci reboot </dev/null) && fail "ключ выкатки: reboot без нового выпуска принят: $out"
grep -q "reboot only into another release" <<<"$out" || fail "ключ выкатки: reboot: $out"
echo "ok   ключ role=deploy: release — да, keys, secret set и reboot без нового выпуска — отказ, в журнале"

# Разница прав — до подписи: лишняя строка outbound с --same-rights не
# подписывается и не заливается.
sed 's/^\(command = .*\)/\1\noutbound = ["192.0.2.1:443"]/' "$work/v2.toml" >"$work/wide.toml"
out=$(WSOS_SSH_KEY=$keys/ci WSOS_SSH_PORT=$((HOST_PORT + 1)) WSOS_SSH_INSECURE=1 WSOS_RELEASE_KEY=$work/release \
    tools/wsos deploy wsos@127.0.0.1 --untested --manifest "$work/wide.toml" --base "$work/base" --app "$work/v2app" --no-reboot --same-rights 2>&1) &&
    fail "--same-rights: выкачено: $out"
grep -q "+ outbound .*: 192.0.2.1:443" <<<"$out" && grep -q "not signed" <<<"$out" || fail "разница прав: $out"
out=$(tools/wsos rights "$work/v2.toml" --manifest "$work/wide.toml") || fail "wsos rights: $out"
grep -q "^+ outbound .*: 192.0.2.1:443" <<<"$out" || fail "wsos rights: $out"
echo "ok   разница прав видна до подписи, --same-rights отказывает"

# Выкатка ключом CI: база та же — заливается только контейнер.
out=$(WSOS_SSH_KEY=$keys/ci WSOS_SSH_PORT=$((HOST_PORT + 1)) WSOS_SSH_INSECURE=1 WSOS_RELEASE_KEY=$work/release \
    tools/wsos deploy wsos@127.0.0.1 --untested --manifest "$work/v2.toml" --base "$work/base" --app "$work/v2app" --no-reboot 2>&1) ||
    fail "tools/wsos deploy: $out"
grep -q "is already on the server" <<<"$out" || fail "база заливалась: $out"
grep -q "stored in slot A, signature ok" <<<"$out" && grep -q "from memory" <<<"$out" || fail "deploy: $out"
id=$(sed -n 's/^release \([0-9a-f]*\) .*stored in slot A.*/\1/p' <<<"$out")
size=$(stat -c %s .wsos/deploy/release.img)
echo "ok   tools/wsos deploy ключом выкатки: залито $((size / 1024)) КиБ, база — из памяти сервера"

# В записанный выпуск ключ выкатки перезагружает сам (FAILURES В8).
out=$(ci reboot </dev/null) || fail "ключ выкатки: reboot в новый выпуск: $out"
retry 30 bash -c "! kill -0 $qemu 2>/dev/null" || fail "после reboot QEMU не остановился"
boot
wait_log "release: slot A: release $id, trial boot 1 of 2" 60 || fail "выпуск не загрузился: $(grep -a 'release\|bundle' "$log")"
wait_log "bundle: base [0-9a-f]*: [0-9]* KiB, SHA-256 ok" 10 || fail "база выпуска не проверена"
runs v2 || fail "программа выпуска не запущена"
audit 1 wsos@127.0.0.1
grep -q "2 components checked, 2 vulnerabilities (2 with a fix), 0 accepted" <<<"$out" || fail "audit: $out"
grep -q "openssl 3.5.0-r0 (base): CVE-2099-1, fixed in 3.5.9-r0" <<<"$out" || fail "audit, база: $out"
grep -q "old-thing 1.0.0 (app): CVE-2099-2 HIGH, fixed in 1.0.1" <<<"$out" || fail "audit, приложение: $out"
grep -q "NOT checked, origin unknown: bin/hello" <<<"$out" || fail "audit, неизвестное: $out"
grep -q $'\x1b' <<<"$out" && fail "audit пропустил управляющий знак в терминал"
grep -q "127.0.0.1\|v2app" "$work/osv.log" && fail "в базу ушло лишнее: $(cat "$work/osv.log")"
components=$out
audit 1 --release .wsos/deploy/release.img
[[ ${out#*:} == "${components#*:}" ]] || fail "файл выпуска и сервер разошлись: $out"
printf 'CVE-2099-1 openssl 2099-01-01 test\nGHSA-test-old old-thing 2099-01-01 test\n' >"$work/accept.txt"
audit 0 wsos@127.0.0.1 --accept "$work/accept.txt"
sed -i 's/^\(GHSA.*\)2099-01-01/\12026-01-01/' "$work/accept.txt"
audit 1 wsos@127.0.0.1 --accept "$work/accept.txt"
grep -q "old-thing.*the acceptance has expired" <<<"$out" || fail "просроченная запись: $out"
OSV_URL=http://127.0.0.1:1 audit 2 wsos@127.0.0.1
grep -q "vulnerabilities" <<<"$out" && fail "без базы — отчёт: $out"
echo "ok   состав: wsos audit находит старое в базе и в приложении; срок принятой записи; без ответа базы — код 2"
# Программа выпуска (hello) выходит с кодом 7 — для ядра это падение: минуту
# (boot::QUIET_MS) выпуск нездоров, и ключ выкатки его не подтверждает (L1
# аудита 16 декабря); потом — подтверждает.
out=$(ci release confirm </dev/null) && fail "ключ выкатки подтвердил нездоровый выпуск: $out"
grep -q "a restricted key does not confirm it" <<<"$out" || fail "release confirm сразу после падения: $out"
# Ключ с правом перезапуска не обходит эту проверку другой командой.
out=$(console key add "can=restart expires=1d $(cat "$keys/ops.pub")" </dev/null) || fail "key add can=restart: $out"
out=$(ops boot confirm </dev/null) && fail "boot confirm ключом с can=restart подтвердил нездоровый выпуск: $out"
grep -q "confirms it with release confirm" <<<"$out" || fail "boot confirm ключом с can=restart: $out"
confirm() { ci release confirm </dev/null >/dev/null 2>&1; }
retry 90 confirm ||
    fail "release confirm ключом выкатки после минуты без падений: $(ci release confirm </dev/null)"
echo "ok   ключ выкатки: нездоровый выпуск — отказ, через минуту без падений — подтверждён"
echo "ok   выпуск с базой из слота: подпись и SHA-256 сошлись, программа выпуска работает, подтверждён ключом выкатки"

# Другая база: без неё — отказ; испорченная — отказ; целиком — записан.
wsos_bundle "$work/v3.img" --rootfs "$work/app" --manifest "$work/v3.toml" --base "$work/base2" >/dev/null
sign "$work/v3.img"
out=$(cat "$work/v3.img.sig" "$work/v3.img" | console release set) && fail "выпуск без чужой базы принят: $out"
grep -q "is not on the server" <<<"$out" || fail "без базы: $out"
python3 - "$work/v3.img.base" "$work/bad.base" <<'EOF'
import sys
d = bytearray(open(sys.argv[1], "rb").read())
d[len(d) // 2] ^= 1
open(sys.argv[2], "wb").write(d)
EOF
out=$(cat "$work/v3.img.sig" "$work/v3.img" "$work/bad.base" | console release set) && fail "испорченная база принята: $out"
grep -q "SHA-256 does not match" <<<"$out" || fail "испорченная база: $out"
# Аудит 16.12, C2: байты после базы шли за конец слота (в соседний слот или
# зеркало заголовка диска) до проверки подписи. Теперь — отказ до записи.
head -c $((300 * 1024)) /dev/urandom >"$work/tail.bin"
out=$(cat "$work/v3.img.sig" "$work/v3.img" "$work/v3.img.base" "$work/tail.bin" | console release set) &&
    fail "данные после базы приняты: $out"
grep -q "data after the base" <<<"$out" || fail "данные после базы: $out"
out=$(console release </dev/null)
grep -q "^slot A: [0-9a-f]* sha256" <<<"$out" || fail "после отказа действующий выпуск не на месте: $out"
out=$(cat "$work/v3.img.sig" "$work/v3.img" "$work/v3.img.base" | console release set) || fail "выпуск с базой: $out"
grep -q "stored in slot B, signature ok" <<<"$out" && grep -q "sent" <<<"$out" || fail "выпуск с базой: $out"
v3=$(sed -n 's/^release \([0-9a-f]*\) .*stored in slot B.*/\1/p' <<<"$out")
echo "ok   другая база: без неё и испорченная — отказ, с ней — записана в слот B"

# Чужой выпуск: другое назначение и никакого. Слот после отказа пуст, поэтому v3 — заново.
ci release rollback </dev/null >/dev/null || fail "rollback перед чужим выпуском"
for target in 'release_target = ["production"]' ''; do
    sed "s/^release_target = .*/$target/" "$work/v3.toml" >"$work/foreign.toml"
    wsos_bundle "$work/foreign.img" --rootfs "$work/v2app" --base "$work/base" --manifest "$work/foreign.toml" >/dev/null ||
        fail "wsos bundle"
    sign "$work/foreign.img"
    out=$(cat "$work/foreign.img.sig" "$work/foreign.img" "$work/foreign.img.base" | console release set) && fail "чужой выпуск принят: $out"
    grep -q "this server is test-1, testing\|this one is test-1, testing" <<<"$out" || fail "чужой выпуск: $out"
done
out=$(cat "$work/v3.img.sig" "$work/v3.img" "$work/v3.img.base" | console release set) || fail "v3 после чужого: $out"
echo "ok   выпуск для другого сервера и без назначения отклонён"

# Откат непробованного: следующая загрузка — действующий A.
out=$(ci release rollback </dev/null) || fail "rollback: $out"
grep -q "trial release $v3 in slot B dropped: the next boot runs slot A" <<<"$out" || fail "rollback пробы: $out"
# База v3 уже в конце слота B: выпуск заливается и пишется без неё.
out=$(cat "$work/v3.img.sig" "$work/v3.img" | console release set) || fail "повторная запись без базы: $out"
grep -q "already in the slot" <<<"$out" || fail "база переписана: $out"
echo "ok   та же база в конце слота: записан только контейнер"
# Отметка о базе осталась, а байты испорчены, пока машина стояла: проверка — до
# записи выпуска, а не на пробной загрузке.
out=$(ci release rollback </dev/null) || fail "rollback перед порчей базы: $out"
log_settled
kill $qemu
wait $qemu 2>/dev/null || true
python3 -I - "$work/releases.img" <<'EOF'
import os, sys
with open(sys.argv[1], "r+b") as f:
    slot = (os.fstat(f.fileno()).st_size // 4096 - 1) // 2
    at = 2 * slot * 4096  # последний блок слота B: им кончается база
    f.seek(at)
    byte = f.read(1)[0]
    f.seek(at)
    f.write(bytes([byte ^ 255]))
EOF
boot
runs v2 || fail "после порчи базы в слоте B не работает v2"
out=$(cat "$work/v3.img.sig" "$work/v3.img" | console release set) && fail "выпуск на испорченную базу принят: $out"
grep -q "is not on the server" <<<"$out" || fail "испорченная база в слоте: $out"
log_has "is not whole on the disk (bad checksum): it must be sent again" || fail "порча базы не названа: $(grep -a 'release' "$log")"
out=$(cat "$work/v3.img.sig" "$work/v3.img" "$work/v3.img.base" | console release set) || fail "v3 с базой после порчи: $out"
echo "ok   испорченная база в конце слота: выпуск без неё отклонён, с ней — записан"
reboot
wait_log "release: slot B: release $v3, trial boot 1 of 2" 60 || fail "v3 не загрузился: $(grep -a release "$log")"
runs v3 || fail "программа v3 не запущена"
audit 0 wsos@127.0.0.1
grep -q "1 components checked, 0 vulnerabilities" <<<"$out" || fail "audit после обновления: $out"
echo "ok   после выпуска с новой базой wsos audit уязвимостей не находит"
out=$(console release confirm </dev/null) || fail "confirm v3: $out"
# Откат подтверждённого: проба прежнего из слота A.
out=$(WSOS_SSH_KEY=$keys/ci WSOS_SSH_PORT=$((HOST_PORT + 1)) WSOS_SSH_INSECURE=1 tools/wsos rollback wsos@127.0.0.1 --no-reboot 2>&1) ||
    fail "tools/wsos rollback: $out"
grep -q "previous release $id in slot A is tried from the next boot" <<<"$out" || fail "rollback: $out"
reboot
wait_log "release: slot A: release $id, trial boot 1 of 2" 60 || fail "откат не загрузил A: $(grep -a release "$log")"
runs v2 || fail "после отката не работает v2"
echo "ok   release rollback: проба отменена; после подтверждения v3 — снова v2 из слота A"

# То же назначение проверяет загрузка: диск выпусков записал другой образ.
cp -r "$secrets" "$work/other"
echo "prod-1 production" >"$work/other/release/target"
sed 's/^release_target = .*/release_target = ["production"]/' "$work/v3.toml" >"$work/foreign.toml"
wsos_bundle "$work/foreign.img" --rootfs "$work/v2app" --base "$work/base" --manifest "$work/foreign.toml" >/dev/null || fail "wsos bundle"
sign "$work/foreign.img"
sed -i 's/^release_target = .*/release_target = ["production", "testing"]/' "$work/factory.toml"
# Выпуски на диске — для testing: и образу другого сервера они не годятся.
why="this server is prod-1, production\|this one is prod-1, production"
SECRETS=$work/other WSOS_EXPECT_ERROR=$why boot
wait_log "release: ERROR: .*\($why\)" 5 || fail "чужой выпуск загружен: $(grep -a release "$log")"
runs factory || fail "вместо чужого выпуска не работает образ"
out=$(cat "$work/foreign.img.sig" "$work/foreign.img" "$work/foreign.img.base" | console release set) || fail "выпуск production: $out"
log_settled
why="this server is test-1, testing\|this one is test-1, testing"
WSOS_EXPECT_ERROR=$why boot
wait_log "release: ERROR: .*\($why\)" 5 || fail "выпуск production загружен: $(grep -a release "$log")"
echo "ok   выпуск для другого сервера, уже лежащий на диске, не загружается"

log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
cat "$log".boot* "$log" >"$work/all.log"
for e in "release rollback: " "keys key add role=deploy"; do
    grep -aq "audit: [0-9]* [0-9]* [0-9]* $e" "$work/all.log" || fail "нет записи журнала: $e"
done
no_panic "$work/all.log" || fail "ошибка в логе ядра"
echo "ok   layers: всё в защищённом журнале"
