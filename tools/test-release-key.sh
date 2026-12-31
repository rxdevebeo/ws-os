#!/usr/bin/env bash
# Смена и отзыв ключа подписи выпусков (FAILURES В7) в QEMU: образ несёт
# рабочий ключ release/ed25519.pub и запасной release/spare.pub.
#   - release key показывает оба; выпуск рабочим ключом — действующий;
#   - release key revoke без отпечатка — только что изменится, с чужим
#     отпечатком — отказ, с отпечатком рабочего — отзыв (в журнале);
#   - подписанное рабочим больше не записывается; запасным — записывается и
#     загружается; отзыв переживает перезагрузку;
#   - ключ только для кода (release/code.pub): те же права — принят и
#     работает, другой манифест — отказ с перечнем, отзыв — отдельно;
#   - правила шлюза wsos-out, он сам и терминатор wsos-tls: ключу кода — отказ, рабочему — строка
#     в ответе; выпуск, чей раздел gateway лжёт о файлах, не запускается ни на
#     ходу, ни после перезагрузки;
#   - то же при загрузке: на диск выпусков записал другой образ, у которого
#     ключ кода — рабочий; слот не загружен, работает образ;
#   - то же со своим ядром в выпуске и испорченным томом, где лежит список
#     принятых: ядро выпуска не запущено;
#   - unrestricted в выпуске при образе без него — слот не загружен;
#   - выпуск без тома (volume = false) под отозванным ключом, отзыв которого
#     есть только на томе: слот не загружен;
#   - список отзывов на диске выпусков полон, а тома нет: ключ не отозван, но
#     проба отменена, и ответ говорит о том и другом;
#   - откат в слот, подписанный отозванным ключом: слот отброшен при
#     загрузке, работает выпуск запасного.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
source tools/qemu-server.sh

hello=$WSOS_TARGET_DIR/x86_64-unknown-none/release/hello
cargo build -q -p wsos-userland --target x86_64-unknown-none --release --target-dir "$WSOS_TARGET_DIR"

mkdir -p out
work=$(mktemp -d out/test-release-key.XXXXXX)
keys=$(mktemp -d)
secrets=$keys/secrets
releases=$work/releases.img
cleanup() {
    if [[ -n ${qemu:-} ]]; then
        kill "$qemu" 2>/dev/null || true
        wait "$qemu" 2>/dev/null || true
    fi
    rm -rf "$keys"
}
trap cleanup EXIT
mkdir -p "$secrets/audit" "$secrets/release" "$secrets/ssh" "$work/rootfs/bin" "$work/rel/bin"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
python3 -I tools/ssh-keys.py host-seed "$keys/host_ed25519" >"$secrets/ssh/host_ed25519"
export WSOS_SSH_DIR=$keys
python3 -c 'import secrets; print(secrets.token_hex(32))' >"$secrets/audit/key"
ssh-keygen -q -t ed25519 -N "" -C release -f "$keys/release"
ssh-keygen -q -t ed25519 -N "" -C spare -f "$keys/spare"
cp "$keys/release.pub" "$secrets/release/ed25519.pub"
cp "$keys/spare.pub" "$secrets/release/spare.pub"
ssh-keygen -q -t ed25519 -N "" -C code -f "$keys/code"
cp "$keys/code.pub" "$secrets/release/code.pub"
code_fp=$(ssh-keygen -lf "$keys/code.pub" | cut -d' ' -f2)
work_fp=$(ssh-keygen -lf "$keys/release.pub" | cut -d' ' -f2)
spare_fp=$(ssh-keygen -lf "$keys/spare.pub" | cut -d' ' -f2)
truncate -s 160M "$releases" "$work/data.img"

cp "$hello" "$work/rootfs/bin/hello"
cp "$hello" "$work/rel/bin/hello"
for name in factory v2 v3; do
    cat >"$work/$name.toml" <<EOF
volume = true
audit = true

[program.$name]
command = ["/bin/hello"]
profile = "unrestricted"
restart = false
EOF
done
# Шлюз исходящего HTTP: вместо него hello, важны только имя и файлы.
cat >>"$work/v2.toml" <<EOF

[program.out]
command = ["/bin/wsos-out", "/app/out.toml"]
profile = "unrestricted"
restart = false

[program.front]
command = ["/bin/wsos-tls"]
profile = "unrestricted"
restart = false
EOF
mkdir -p "$work/rel/app"
cp "$hello" "$work/rel/bin/wsos-out"
cp "$hello" "$work/rel/bin/wsos-tls"
echo "limit = 1" >"$work/rel/app/out.toml"
wsos_bundle "$work/v2.img" --rootfs "$work/rel" --manifest "$work/v2.toml" >/dev/null
wsos_bundle "$work/v3.img" --rootfs "$work/rel" --manifest "$work/v3.toml" >/dev/null
sign() { # sign КЛЮЧ ФАЙЛ → ФАЙЛ.КЛЮЧ.sig
    rm -f "$2.sig"
    ssh-keygen -q -Y sign -f "$keys/$1" -n wsos-release "$2" </dev/null
    mv "$2.sig" "$2.$1.sig"
}
sed 's/^volume = true/volume = false/; s/program.v2/program.novol/' "$work/v2.toml" >"$work/novol.toml"
wsos_bundle "$work/novol.img" --rootfs "$work/rel" --manifest "$work/novol.toml" >/dev/null
sign release "$work/novol.img"
sign release "$work/v2.img"
sign release "$work/v3.img"
sign spare "$work/v3.img"
# Тот же манифест, что у v2, но другие файлы; и v3 — с другой программой.
mkdir -p "$work/code"
cp -r "$work/rel/bin" "$work/rel/app" "$work/code/"
echo new >"$work/code/marker"
wsos_bundle "$work/code.img" --rootfs "$work/code" --manifest "$work/v2.toml" >/dev/null
sed 's/^restart = false/&\nmemory_mib = 2000/' "$work/v2.toml" >"$work/wider.toml"
wsos_bundle "$work/wider.img" --rootfs "$work/code" --manifest "$work/wider.toml" >/dev/null
sed '1i release_epoch = 7' "$work/v2.toml" >"$work/epoch.toml"
wsos_bundle "$work/epoch.img" --rootfs "$work/code" --manifest "$work/epoch.toml" >/dev/null
# Те же правила словами раздела, но не на деле: правлен готовый контейнер.
LC_ALL=C sed 's/limit = 1$/limit = 9/' "$work/code.img" >"$work/lie.img"
cmp -s "$work/code.img" "$work/lie.img" && fail "lie.img не отличается от code.img"
cp -r "$work/code" "$work/looser"
echo "limit = 9" >"$work/looser/app/out.toml"
wsos_bundle "$work/rules.img" --rootfs "$work/looser" --manifest "$work/v2.toml" >/dev/null
cp "$work/code/app/out.toml" "$work/looser/app/out.toml"
echo >>"$work/looser/bin/wsos-out"
wsos_bundle "$work/gate.img" --rootfs "$work/looser" --manifest "$work/v2.toml" >/dev/null
cp "$work/code/bin/wsos-out" "$work/looser/bin/wsos-out"
echo >>"$work/looser/bin/wsos-tls"
wsos_bundle "$work/front.img" --rootfs "$work/looser" --manifest "$work/v2.toml" >/dev/null
for name in v3 code wider epoch lie rules gate front; do sign code "$work/$name.img"; done
sign release "$work/rules.img"

export ROOTFS=$work/rootfs SECRETS=$secrets MANIFEST=$work/factory.toml MEMORY=1G TIMEOUT=300 RELEASE_DISK=$releases DATA_DISK=$work/data.img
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
n=0
boot() {
    if [[ -n ${qemu:-} ]]; then
        kill $qemu 2>/dev/null || true
        wait $qemu 2>/dev/null || true
        cp "$log" "$log.boot$n"
    fi
    n=$((n + 1))
    start_server "release-key-${work##*.}"
    trap cleanup EXIT
}
reboot() {
    out=$(console reboot </dev/null) || fail "reboot: $out"
    retry 30 bash -c "! kill -0 $qemu 2>/dev/null" || fail "после reboot QEMU не остановился"
    boot
}
runs() { wait_log "user: $1\[[0-9]*\]: \(exited with code\|started at\)" 60; }
store() { # store ИМЯ КЛЮЧ: release set, вывод в $out
    out=$(cat "$work/$1.img.$2.sig" "$work/$1.img" | console release set)
}

boot
wait_log "release: .*no release in effect: image bundle" 30 || fail "без выпуска не образ: $(grep -a 'release' "$log")"
out=$(console release key </dev/null) || fail "release key: $out"
grep -q "working: $work_fp$" <<<"$out" && grep -q "spare: $spare_fp$" <<<"$out" || fail "release key: $out"
store v2 release || fail "release set v2: $out"
reboot
wait_log "release: slot A: release .*trial boot 1 of 2" 30 || fail "v2 не пробуется: $(grep -a 'release' "$log")"
out=$(console release confirm </dev/null) || fail "release confirm: $out"
echo "ok   оба ключа в образе (release key), выпуск рабочим ключом действует в слоте A"

grep -q "code only: $code_fp: " <<<"$(console release key </dev/null)" || fail "release key не показал ключ кода"
refused() { # refused ИМЯ ЧТО-В-ОТВЕТЕ: ключ кода не записывает выпуск
    store "$1" code && fail "ключом кода записан $1: $out"
    grep -q "signed by the code-only key" <<<"$out" && grep -q -- "$2" <<<"$out" || fail "отказ ключу кода, $1: $out"
}
refused v3 "+ program v3"
refused wider "memory_mib v2"
refused epoch "~ release_epoch: None -> Some(7)"
refused rules "files of the WS-OS programs change: /app/out.toml"
refused gate "files of the WS-OS programs change: /bin/wsos-out"
refused front "files of the WS-OS programs change: /bin/wsos-tls"
[[ $(console release gateway /app/out.toml </dev/null) == "limit = 1" ]] || fail "release gateway не показал правил"
grep -q "^$(sha256sum "$work/rel/app/out.toml" | cut -d' ' -f1) /app/out.toml$" <<<"$(console release gateway </dev/null)" ||
    fail "release gateway: $(console release gateway </dev/null)"
# То же до подписи: wsos показывает строки правил, --same-rights отказывает.
mkdir -p "$work/newapp"
echo "limit = 9" >"$work/newapp/out.toml"
cli() {
    WSOS_SSH_KEY=$keys/client WSOS_SSH_PORT=$((HOST_PORT + 1)) WSOS_SSH_INSECURE=1 \
        timeout 120 "$WSOS_TARGET_DIR/host/release/wsos" "$@" 2>&1 </dev/null
}
out=$(cli rights wsos@127.0.0.1 --manifest "$work/v2.toml" --app "$work/newapp") || fail "wsos rights: $out"
grep -q "^~ /app/out.toml: the rules of wsos-out change$" <<<"$out" && grep -q "^ *-limit = 1$" <<<"$out" &&
    grep -q "^ *+limit = 9$" <<<"$out" || fail "wsos rights не показал правил: $out"
grep -q "/bin/wsos-out" <<<"$out" && fail "wsos rights без базы судит о самом шлюзе: $out"
out=$(cli rights wsos@127.0.0.1 --manifest "$work/v2.toml" --app "$work/code/app") || fail "wsos rights: $out"
[[ $out == "rights: the same" ]] || fail "wsos rights, правила те же: $out"
out=$(cli deploy wsos@127.0.0.1 --untested --manifest "$work/v2.toml" --base "$work/rel" --app "$work/newapp" \
    --key "$keys/release" --no-reboot --same-rights --work "$work/deploy") && fail "--same-rights: новые правила выкачены: $out"
grep -q -- "--same-rights: not signed" <<<"$out" && grep -q "+limit = 9" <<<"$out" || fail "--same-rights, правила: $out"
echo "ok   wsos rights и deploy показывают строки правил wsos-out, --same-rights отказывает"
store rules release || fail "новые правила рабочим ключом: $out"
grep -q "~ files of the WS-OS programs change: /app/out.toml" <<<"$out" || fail "смена правил не названа: $out"
echo "ok   правила и файл шлюза wsos-out, файл wsos-tls: ключу кода — отказ, рабочему — строка в ответе"
store code code || fail "выпуск ключом кода: $out"
grep -q "rights change" <<<"$out" && fail "у выпуска ключом кода изменились права: $out"
reboot
wait_log "release: slot B: release .*trial boot 1 of 2 .*signature ok" 30 || fail "выпуск ключом кода не пробуется: $(grep -a 'release' "$log")"
runs v2 || fail "программа выпуска, подписанного ключом кода, не запущена"
out=$(console release confirm </dev/null) || fail "release confirm после ключа кода: $out"
echo "ok   ключ только для кода: тот же манифест — принят и работает, другая программа, бюджет и эпоха — отказ"

# Раздел gateway называет прежние правила, а в выпуске другие.
why="files of the WS-OS programs change: /app/out.toml"
store lie code || fail "release set lie: $out"
out=$(console release live </dev/null) && fail "выпуск с чужими правилами запущен на ходу: $out"
grep -q "$why" <<<"$out" || fail "release live, чужие правила: $out"
store lie code || fail "release set lie: $out"
WSOS_EXPECT_ERROR=$why reboot
wait_log "apps: ERROR: $why: no programs started" 60 || fail "чужие правила после перезагрузки: $(grep -a 'release\|apps' "$log")"
grep -aq "user: \(v2\|out\|front\)\[" "$log" && fail "запущена программа выпуска с чужими правилами"
out=$(console release cancel </dev/null) || fail "release cancel lie: $out"
reboot
wait_log "release: slot B: release .*signature ok" 30 || fail "после отмены работает не слот B: $(grep -a 'release' "$log")"
runs v2 || fail "после отмены программа не запущена"
echo "ok   выпуск, чей раздел gateway не сходится с файлами, не запускается"

# Диск выпусков переписан мимо release set этого сервера. Копии дисков: дальше
# тест идёт с прежних.
log_settled
kill $qemu
wait $qemu 2>/dev/null || true
cp "$releases" "$work/releases2.img"
cp "$work/data.img" "$work/data2.img"
cp "$releases" "$work/releases3.img"
cp "$work/data.img" "$work/data3.img"
cp -r "$secrets" "$keys/loose"
rm "$keys/loose/release/"*.pub
cp "$keys/code.pub" "$keys/loose/release/ed25519.pub"
export RELEASE_DISK=$work/releases2.img DATA_DISK=$work/data2.img SECRETS=$keys/loose
boot
store wider code || fail "образ с ключом кода вместо рабочего: $out"
reboot
wait_log "release: slot A: release .*trial boot 1 of 2" 30 || fail "wider не пробуется: $(grep -a 'release' "$log")"
out=$(console release confirm </dev/null) || fail "release confirm wider: $out"
export SECRETS=$secrets
why="release set of this server did not accept it"
WSOS_EXPECT_ERROR=$why boot
wait_log "release: ERROR: .*$why" 5 && wait_log "slot A: slot kept, image bundle for this boot" 5 ||
    fail "выпуск ключа кода, записанный другим образом, загружен: $(grep -a 'release' "$log")"
runs factory || fail "вместо чужого выпуска не работает образ"
log_lacks "user: v2\[" || fail "запущена программа чужого выпуска"
echo "ok   выпуск ключа кода, записанный на диск мимо release set, не загружается: работает образ"

# Том испорчен, и список принятых не прочитать. Проверку после монтирования
# делало бы ядро самого выпуска: судить обязано ядро образа.
export RELEASE_DISK=$work/releases3.img DATA_DISK=$work/data3.img SECRETS=$keys/loose
printf 'allow\n' >"$keys/loose/release/kernel"
boot
cp "${log%.log}.kernel" "$work/own.kernel"
wsos_bundle "$work/own.img" --rootfs "$work/code" --manifest "$work/wider.toml" --kernel "$work/own.kernel" >/dev/null
sign code "$work/own.img"
store own code || fail "образ с ключом кода вместо рабочего, выпуск с ядром: $out"
log_settled
kill $qemu
wait $qemu 2>/dev/null || true
python3 -I - "$work/data3.img" <<'PY'
import sys
with open(sys.argv[1], "r+b") as f:
    hit = 0
    for block in (0, 1, 16384, 16385):  # SUPERS в store/src/journal.rs
        f.seek(block * 4096)
        if f.read(6) == b"WSOSST":
            f.seek(block * 4096 + 200)
            f.write(b"broken")
            hit += 1
    assert hit, "суперблоков нет"
PY
cp -r "$secrets" "$keys/allow"
printf 'allow\n' >"$keys/allow/release/kernel"
export SECRETS=$keys/allow
WSOS_READY_LOG="slot dropped\|slot kept\|chain: starting kernel" WSOS_EXPECT_ERROR=$why boot
wait_log "release: ERROR: .*$why" 5 && wait_log "release: WARNING: the volume that lists the accepted releases" 5 ||
    fail "список принятых не прочитан, а отказа нет: $(grep -a 'release\|chain' "$log")"
wait_log "http: listening" 60 || fail "образ не загрузился: $(tail -5 "$log")"
log_lacks "chain: starting kernel" || fail "запущено ядро непринятого выпуска ключа кода"
export SECRETS=$secrets RELEASE_DISK=$work/releases2.img DATA_DISK=$work/data2.img
echo "ok   том испорчен: ядро непринятого выпуска ключа кода не запускается"

# Образ без unrestricted: выпуск с ним подписан рабочим ключом, но не годится.
store v2 release || fail "release set v2: $out"
sed 's/^profile = .*/profile = "bun"/' "$work/factory.toml" >"$work/strict.toml"
export MANIFEST=$work/strict.toml
why="profile unrestricted is for test images only"
WSOS_EXPECT_ERROR=$why boot
wait_log "release: ERROR: .*$why" 5 || fail "unrestricted в выпуске загружен: $(grep -a 'release' "$log")"
grep -aq "user: v2\[" "$log" && fail "запущена программа unrestricted"
echo "ok   выпуск с unrestricted при образе без него не загружается"

# Диск выпусков, где отзыва нет, а действует выпуск без тома: понадобится, когда
# ключ отзовут.
export MANIFEST=$work/factory.toml
# В другом слоте этого диска так и лежит выпуск, который сервер не принимал.
foreign="release set of this server did not accept it"
WSOS_EXPECT_ERROR=$foreign boot
store novol release || fail "release set novol: $out"
reboot
wait_log "release: slot .: release .*trial boot 1 of 2" 30 || fail "novol не пробуется: $(grep -a 'release' "$log")"
runs novol || fail "программа выпуска без тома не запущена"
out=$(console release confirm </dev/null) || fail "release confirm novol: $out"
log_settled

export RELEASE_DISK=$releases DATA_DISK=$work/data.img
boot
wait_log "release: slot B: release .*signature ok" 30 || fail "принятый выпуск ключа кода не загружен: $(grep -a 'release' "$log")"
runs v2 || fail "программа принятого выпуска ключа кода не запущена"
echo "ok   принятый выпуск ключа кода загружается и после подтверждения"

out=$(console release key revoke </dev/null) || fail "release key revoke без отпечатка: $out"
grep -q "or the code-only key: release key revoke $code_fp" <<<"$out" || fail "предпросмотр молчит о ключе кода: $out"
out=$(console release key revoke "$code_fp" </dev/null) || fail "отзыв ключа кода: $out"
grep -q "code-only release key $code_fp revoked" <<<"$out" && grep -q "slot B (in effect) is signed by it" <<<"$out" ||
    fail "отзыв ключа кода: $out"
store code code && fail "выпуск отозванным ключом кода записан: $out"
grep -q "signed by a revoked key" <<<"$out" || fail "отозванный ключ кода: $out"
store v2 release || fail "рабочий ключ после отзыва ключа кода: $out"
reboot
wait_log "release: slot A: release .*trial boot 1 of 2" 30 || fail "v2 после отзыва ключа кода: $(grep -a 'release' "$log")"
out=$(console release confirm </dev/null) || fail "release confirm: $out"
echo "ok   отзыв ключа кода: рабочий действует, выпуск отозванным не записан"

out=$(console release key revoke </dev/null) || fail "release key revoke без отпечатка: $out"
grep -q "revoke the working release key $work_fp?" <<<"$out" && grep -q "slot A (in effect) is signed by it" <<<"$out" &&
    grep -q "confirm: release key revoke $work_fp" <<<"$out" || fail "предпросмотр отзыва: $out"
out=$(console release key revoke "$spare_fp" </dev/null) && fail "отзыв по чужому отпечатку принят: $out"
grep -q "is not the working key" <<<"$out" || fail "чужой отпечаток: $out"
out=$(console release key </dev/null)
grep -q "working: .*revoked" <<<"$out" && fail "отозван без подтверждения: $out"
out=$(console release key revoke "$work_fp" </dev/null) || fail "release key revoke: $out"
grep -q "working release key $work_fp revoked" <<<"$out" || fail "отзыв: $out"
out=$(console release key </dev/null)
grep -q "working: $work_fp (revoked)" <<<"$out" || fail "release key после отзыва: $out"
out=$(console release key revoke "$work_fp" </dev/null) && fail "повторный отзыв: $out"
grep -q "already revoked" <<<"$out" || fail "повторный отзыв: $out"
echo "ok   release key revoke: без отпечатка — предпросмотр, чужой отпечаток — отказ, с отпечатком рабочего — отозван"

store v3 release && fail "выпуск отозванным ключом записан: $out"
grep -q "signed by a revoked key" <<<"$out" || fail "отозванный ключ: $out"
store v3 spare || fail "выпуск запасным ключом: $out"
grep -q "stored in slot B, signature ok" <<<"$out" || fail "выпуск запасным ключом: $out"
reboot
wait_log "release: slot B: release .*trial boot 1 of 2 .*signature ok" 30 || fail "v3 не пробуется: $(grep -a 'release' "$log")"
runs v3 || fail "программа v3 не запущена"
out=$(console release confirm </dev/null) || fail "release confirm v3: $out"
echo "ok   отозванным ключом выпуск не записан, запасным — записан, загружен и подтверждён"

boot
wait_log "release: slot B: release .*signature ok" 30 || fail "v3 не загружен: $(grep -a 'release' "$log")"
out=$(console release key </dev/null)
grep -q "working: $work_fp (revoked)" <<<"$out" || fail "отзыв не пережил перезагрузку: $out"
# Откат в слот A — он подписан отозванным ключом: при загрузке отброшен.
out=$(console release rollback </dev/null) || fail "release rollback: $out"
reboot
wait_log "release: WARNING: slot A: signed by a revoked key" 30 || fail "слот отозванного ключа не отброшен: $(grep -a 'release' "$log")"
runs v3 || fail "после отката не работает выпуск запасного ключа"
# Неудачный release set стирает целевой слот до проверки подписи: поэтому
# после отката.
store v2 release && fail "после перезагрузки выпуск отозванным ключом записан: $out"
grep -q "signed by a revoked key" <<<"$out" || fail "после перезагрузки: $out"
echo "ok   отзыв пережил перезагрузку; откат в слот отозванного ключа — слот отброшен, работает выпуск запасного"

log_settled
export RELEASE_DISK=$work/releases2.img
why="it runs without the volume and is signed by the key $work_fp revoked on the volume"
WSOS_EXPECT_ERROR="$why\|$foreign" boot
wait_log "release: ERROR: .*runs without the volume and is signed by the key" 30 ||
    fail "выпуск без тома под отозванным ключом загружен: $(grep -a 'release' "$log")"
runs factory || fail "вместо выпуска под отозванным ключом не работает образ"
grep -aq "user: novol\[" "$log" && fail "запущена программа выпуска под отозванным ключом"
echo "ok   выпуск без тома под отозванным ключом не загружается, хотя диск выпусков отзыв потерял"

# Полный список: чужие ключи записаны на диск выпусков мимо сервера.
log_settled
sed 's/^volume = true/volume = false/' "$work/factory.toml" >"$work/bare.toml"
# Один пустой диск без тома сервер под выпуски не берёт: первый раз их два.
truncate -s 160M "$work/releases4.img" "$work/blank.img"
export RELEASE_DISK=$work/releases4.img DATA_DISK=$work/blank.img MANIFEST=$work/bare.toml
boot
store novol release || fail "release set novol без тома: $out"
log_settled
kill $qemu
wait $qemu 2>/dev/null || true
python3 -I - "$RELEASE_DISK" <<'PY'
import sys
with open(sys.argv[1], "r+b") as f:
    size = f.seek(0, 2)
    for at in (0, (size // 4096 - 1) * 4096):  # Header в manifest/src/release.rs
        f.seek(at)
        b = bytearray(f.read(512))
        assert b[:8] == b"WSOSREL1", "заголовка нет"
        b[360:488] = b"".join(bytes([n]) * 32 for n in range(1, 5))
        h = 0xCBF29CE484222325
        for c in b[:504]:
            h = (h ^ c) * 0x100000001B3 % 2**64
        b[504:] = h.to_bytes(8, "little")
        f.seek(at)
        f.write(b)
PY
export DATA_DISK=
boot
wait_log "release: slot .: release .*trial boot 1 of 2" 30 || fail "novol без тома не пробуется: $(grep -a 'release' "$log")"
runs novol || fail "программа пробного выпуска без тома не запущена"
out=$(console release key revoke "$work_fp" </dev/null) && fail "отзыв, который некуда записать, принят: $out"
grep -q "nothing revoked, but the trial release is cancelled" <<<"$out" || fail "отзыв при полном списке: $out"
out=$(console release key </dev/null) || fail "release key: $out"
grep -q "working: $work_fp$" <<<"$out" || fail "ключ отозван вопреки ответу: $out"
out=$(console release confirm </dev/null) && fail "отменённая проба подтверждена: $out"
echo "ok   список отзывов полон и тома нет: ключ не отозван, проба отменена, ответ говорит об этом"

log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
cat "$log".boot* "$log" >"$work/all.log"
grep -aq "audit: [0-9]* [0-9]* [0-9]* release working release key $work_fp revoked" "$work/all.log" || fail "отзыва нет в журнале"
no_panic "$work/all.log" || fail "ошибка в логе ядра"
echo "ok   release-key: отзыв в защищённом журнале, паник нет"
