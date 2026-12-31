#!/usr/bin/env bash
# Ключ хранилища, запечатанный в TPM (kernel/src/vaultkey.rs),
# в QEMU со swtpm:
#   first     первая загрузка: питание пропало до первой записи на том; ключ,
#             ключ хоста и журнал — свои, закрытые секреты образа не читаются;
#             программа ждёт secret set; запасной ключ выдаётся один раз;
#             после перезагрузки всё открывается само; с чужим драйвером UEFI
#             машина заперта, без него открывается снова;
#   release   выпуск с новым ядром: обрыв до заголовка выпусков и после него,
#             проба открывает ключ, отмена стирает её копию; подтверждение
#             стирает копию прежнего ядра (обрыв до стирания), откат запечатывает
#             её заново (обрыв до заголовка);
#   image     другой образ: машина заперта, но доступна; чужой запасной ключ —
#             отказ, верный открывает всё без перезагрузки, и копии пишутся
#             заново; другой TPM — запасной ключ и перезагрузка, ещё один —
#             vault reset и tools/secrets-send.sh;
#   lost      на томе испорчен служебный файл с запретами (карантин): ядро
#             помнит, что записало его, и программ не запускает, пока
#             администратор не примет потерю (boot clear --lost); то же, когда
#             пропали обе копии самого списка, а счётчика в TPM ещё нет;
#   rollback  диск тома заменён прежней копией: машина заперта, запасной ключ
#             принимает том, а смена доступа к SSH ждёт подтверждения и
#             после этого; пропал список отзывов — остаётся только ключ
#             владельца; стёртый том не сходит за первую загрузку;
#   pin       запертая машина помнит, что ключ FIDO2 образа принимается только
#             с PIN;
#   accepted  оба диска подменены: на них выпуск ключа кода с чужим ядром и
#             запись, что сервер его принял; ядро не запускается, а настоящий
#             принятый выпуск работает и на запертой машине;
#   none      без TPM ключ не запечатан, и status это говорит; tpm =
#             "required" не даёт программам запуститься.
#   PARTS     какие части выполнить (все; каждая следующая продолжает прежнюю,
#             lost, rollback, pin, accepted и none — сами по себе)
# Обрывы — в паузах ядра с фичей seal-cut-test: QEMU убивают, и на дисках
# остаётся то, что ядро успело записать.
#
# Нужны swtpm и OVMF (переменная OVMF — как у tools/qemu.sh).
set -euo pipefail
cd "$(dirname "$0")/.."
command -v swtpm >/dev/null || { echo "skip sealing: нет swtpm"; exit 0; }
source tools/env.sh
source tools/qemu-server.sh
source tools/swtpm.sh
PARTS=${PARTS:-first release image lost rollback pin accepted none}
# Отладочное ядро считает SHA-256 и подписи минутами.
# Запечатывание — только при измеренной загрузке: UEFI, что бы ни стояло в окружении.
export FIRMWARE=uefi PROFILE=${PROFILE:-release} WSOS_TEST_ROUTES=1 WSOS_TRUST_GATEWAY=1 FEATURES=seal-cut-test

mkdir -p out
work=$(mktemp -d out/test-sealing.XXXXXX)
keys=$(mktemp -d)
secrets=$keys/secrets
qemu=
off() {
    [[ -n $qemu ]] || return 0
    kill -9 "$qemu" 2>/dev/null || true
    wait "$qemu" 2>/dev/null || true
    qemu=
}
cleanup() {
    off
    stop_tpm
    rm -rf "$keys"
}
trap cleanup EXIT

mkdir -p "$secrets/audit" "$secrets/release" "$secrets/vault" "$secrets/program/app" "$work/rootfs/bin"
random_hex() { python3 -c 'import secrets; print(secrets.token_hex(32))'; }
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
ssh-keygen -q -t ed25519 -N "" -C release -f "$keys/release"
for key in revoked locked other-tpm; do ssh-keygen -q -t ed25519 -N "" -C "wsos-test-$key" -f "$keys/$key"; done
cat "$keys/client.pub" "$keys/revoked.pub" "$keys/locked.pub" "$keys/other-tpm.pub" >"$keys/authorized_keys"
image_host=$(ssh-keygen -lf "$keys/host_ed25519.pub" | cut -d' ' -f2)
# Закрытые секреты в образе — нарочно: машина с TPM их не берёт.
random_hex >"$secrets/audit/key"
random_hex >"$secrets/vault/key"
echo "from-the-image" >"$secrets/program/app/token"
cp "$keys/release.pub" "$secrets/release/ed25519.pub"
echo allow >"$secrets/release/kernel"

cargo build -q -p wsos-userland --target x86_64-unknown-none --release --target-dir "$WSOS_TARGET_DIR"
cp "$WSOS_TARGET_DIR/x86_64-unknown-none/release/secret" "$work/rootfs/bin/app"
manifest() { # manifest ФАЙЛ [СТРОКА]
    cat >"$1" <<EOF
volume = true
audit = true
${2:-}

[program.app]
command = ["/bin/app"]
profile = "unrestricted"
secrets = ["token"]
secret_env = ["TOKEN=token"]

[job.once]
command = ["/bin/app"]
profile = "unrestricted"
console = true
timeout_s = 5
EOF
}
manifest "$work/app.toml"
export WSOS_SSH_DIR=$keys ROOTFS=$work/rootfs SECRETS=$secrets MANIFEST=$work/app.toml \
    MEMORY=1G CPU=max DISK= TIMEOUT=240 DATA_DISK=$work/data.img RELEASE_DISK=$work/releases.img
truncate -s 160M "$DATA_DISK"
truncate -s 160M "$RELEASE_DISK"
image() { # image ИМЯ: образ из нынешних секретов и манифеста
    OUT=$work/$1.img tools/build.sh >"$work/build-$1.txt" 2>&1 ||
        { tail -20 "$work/build-$1.txt" >&2; echo "FAIL sealing: сборка $1" >&2; exit 1; }
}
image one
# Ядра выпусков — то же ядро с лишним байтом в конце: другой SHA-256, другой PCR 11.
for k in k1 k2; do
    { cat "$work/one.kernel"; printf '%s' "$k"; } >"$work/$k.kernel"
    wsos_bundle "$work/$k.img" --rootfs "$ROOTFS" --manifest "$MANIFEST" --kernel "$work/$k.kernel" >/dev/null
    ssh-keygen -q -Y sign -f "$keys/release" -n wsos-release "$work/$k.img" </dev/null
done

run_ssh() {
    timeout "${WAIT:-90}" ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile="$keys/known" -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes \
        -i "$keys/client" wsos@127.0.0.1 "$@"
}
console() { run_ssh "$@" </dev/null; }
# Отозванный ключ образа (key del) не входит — и запертая машина это помнит.
revoked() { # revoked КОГДА [КЛЮЧ]
    timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/${2:-revoked}" wsos@127.0.0.1 version \
        </dev/null >/dev/null 2>&1 && fail "отозванный ключ ${2:-revoked} входит: $1"
    return 0
}
# Отзыв на запертой машине: на том его не записать.
revoke_locked() {
    out=$(console key del "$(ssh-keygen -lf "$keys/$1.pub" | cut -d' ' -f2)") && fail "key del $1 обещает сохранённое: $out"
    grep -q "not saved on the volume" <<<"$out" && grep -q "not-saved" <<<"$out" || fail "key del $1: $out"
    revoked "после key del на запертой машине" "$1"
}
retry() { # retry СЕКУНД КОМАНДА…
    local n=$1
    shift
    for ((i = 0; i < n * 4; i++)); do
        "$@" && return 0
        sleep .25
    done
    return 1
}
shown() { grep -a "vault:\|release:\|chain:\|apps:\|panic\|EXCEPTION" "$log" | tail -25; }
image=$work/one.img
n=0
boot() {
    off
    [[ $n == 0 ]] || cp "$log" "$work/boot$n.log"
    n=$((n + 1))
    rm -f "$keys/known"
    start_server sealing "$image"
    trap cleanup EXIT
}
# Обрыв питания в паузе $1.
cut_at() {
    wait_log "vault: test: $1" 60 || fail "нет паузы «$1»: $(shown)"
    off
}
reboot() {
    out=$(console reboot) || fail "reboot: $out"
    retry 60 gone || fail "после reboot QEMU не остановился"
    qemu=
    boot
}
gone() { ! kill -0 "$qemu" 2>/dev/null; }
open_log="vault: the vault key is unsealed by the TPM"
opened() {
    wait_log "$open_log" 5 || fail "ключ не открылся: $(shown)"
    retry 60 console status >/dev/null || fail "SSH не отвечает: $(shown)"
}
copies() { # copies ЧИСЛО: столько копий ключа на томе
    has_copies() { [[ $(console vault | grep -c '^copy ') == "$1" ]]; }
    retry 15 has_copies "$1" || fail "копий ключа не $1: $(console vault)"
}
host_of() { ssh-keygen -lf "$keys/known" | cut -d' ' -f2; }
state() { console status --json | python3 -I -c 'import json,sys; v=json.load(sys.stdin); print(v["vault"]["state"], v["vault"]["spare_taken"], v["health"])'; }
journal() { console status --json | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["journal"])'; }
send_release() { cat "$work/$1.img.sig" "$work/$1.img" | run_ssh release set; }
part() { [[ " $PARTS " == *" $1 "* ]]; }

start_tpm "$work/tpm" || { echo "FAIL sealing: swtpm: $(cat "$work/tpm/log")"; exit 1; }

if part first; then
    # Пауза — ещё при загрузке, до HTTP: ждать его поздно.
    WSOS_READY_LOG="vault: test: a new key" boot
    cut_at "a new key, not on the volume"
    boot
    wait_log "vault: first boot: a new vault key is made and sealed in the TPM" 5 || fail "первая загрузка: $(shown)"
    wait_log "vault: test: a new key" 5
    retry 60 console status >/dev/null || fail "SSH не отвечает: $(shown)"
    echo "ok   питание пропало до первой записи: следующая загрузка — снова первая"
    log_has "WARNING: secrets of the image are not used.*audit/key.*vault/key" || fail "о секретах образа не сказано: $(shown)"
    host=$(host_of)
    [[ $host != "$image_host" ]] || fail "ключ хоста — из образа"
    wait_log "apps: app: waiting for secrets token" 30 || fail "программа не ждёт секрета: $(shown)"
    log_has "audit = true, but there is no key" || fail "журнал включён ключом образа"
    [[ $(journal) == no-key ]] || fail "status: journal: $(journal)"
    [[ $(state) == "sealed False unhealthy" ]] || fail "status: $(state)"
    out=$(console ps)
    grep -q "app .*waiting for secrets token" <<<"$out" || fail "ps: $out"
    out=$(run_ssh secret set app token <<<"first-value") || fail "secret set: $out"
    grep -q "saved on the data volume (encrypted)" <<<"$out" || fail "secret set: $out"
    wait_log "token: 11 bytes" 30 || fail "программа не запустилась: $(shown)"
    audit_key=$(random_hex)
    out=$(run_ssh audit rekey <<<"$audit_key") || fail "audit rekey: $out"
    grep -q "journal on" <<<"$out" || fail "audit rekey: $out"
    [[ $(journal) == own-key ]] || fail "status: journal после audit rekey: $(journal)"
    echo "ok   первая загрузка: ключи свои, образ не нужен; программа дождалась secret set, журнал — audit rekey"
    spare=$(console vault spare | head -1)
    [[ $spare =~ ^([0-9a-f]{8}-){7}[0-9a-f]{8}$ ]] || fail "запасной ключ: $spare"
    out=$(console vault spare) && fail "запасной ключ выдан дважды: $out"
    [[ $(state) == "sealed True ok" ]] || fail "status: $(state)"
    copies 1
    out=$(console key del "$(ssh-keygen -lf "$keys/revoked.pub" | cut -d' ' -f2)") || fail "key del: $out"
    revoked "после key del"
    # Ни ключа, ни секрета на дисках открыто нет.
    grep -aq "first-value\|$audit_key\|${spare:0:17}" "$DATA_DISK" "$log" && fail "секрет открыто на томе или в логе"
    reboot
    opened
    [[ $(host_of) == "$host" ]] || fail "ключ хоста сменился после перезагрузки"
    wait_log "token: 11 bytes" 30 || fail "секрет после перезагрузки: $(shown)"
    log_has "audit: journal on" || fail "журнал после перезагрузки: $(shown)"
    [[ $(state) == "sealed True ok" ]] || fail "status: $(state)"
    echo "ok   перезагрузка: TPM открыл ключ, секрет, журнал и ключ хоста на месте"
    drivers() { grep -aoE "tpm: PCR 2 [0-9a-f]{64}" "$log" | tail -1; }
    clean=$(drivers)
    [[ $clean =~ [1-9a-f]$|[1-9a-f]{2} ]] || fail "PCR 2 не измерен: $clean"
    off
    UEFI_DRIVER=1 WSOS_EXPECT_ERROR="vault: ERROR: the vault key does not open" boot
    [[ $(drivers) != "$clean" ]] || fail "драйвер UEFI не изменил PCR 2: $clean"
    wait_log "vault: ERROR: the vault key does not open: no copy of the key for this boot" 5 || fail "ключ открылся с чужим драйвером UEFI: $(shown)"
    retry 60 console status >/dev/null || fail "SSH запертой машины не отвечает: $(shown)"
    [[ $(state) == "locked True unhealthy" ]] || fail "status: $(state)"
    boot
    opened
    [[ $(drivers) == "$clean" ]] || fail "PCR 2 без драйвера: $(drivers), а был $clean"
    [[ $(state) == "sealed True ok" ]] || fail "status: $(state)"
    echo "ok   чужой драйвер UEFI: машина заперта; без него ключ открылся сам"
    # Секрет, который объявил только новый выпуск: без значения подмены нет.
    sed 's/^secrets = \["token"\]/secrets = ["token", "late"]/; s/TOKEN=token/TOKEN=late/' "$MANIFEST" >"$work/late.toml"
    wsos_bundle "$work/late.img" --rootfs "$ROOTFS" --manifest "$work/late.toml" >/dev/null
    ssh-keygen -q -Y sign -f "$keys/release" -n wsos-release "$work/late.img" </dev/null
    out=$(send_release late) || fail "release set late: $out"
    out=$(console release live) && fail "выпуск включён без нового секрета: $out"
    grep -q "secrets without a value (app: late)" <<<"$out" || fail "release live: $out"
    out=$(run_ssh secret set app late <<<"four") || fail "secret set для записанного выпуска: $out"
    grep -q "for the stored release" <<<"$out" || fail "secret set для записанного выпуска: $out"
    out=$(console release live) || fail "release live: $out"
    wait_log "token: 4 bytes" 30 || fail "программа без нового секрета: $(shown)"
    out=$(console release rollback) || fail "release rollback: $out"
    out=$(console secret del app late) || fail "secret del: $out"
    echo "ok   новый секрет передан до release live: перезагрузка не нужна"
fi

if part release; then
    send_release k1 >"$work/set.txt" 2>&1 &
    cut_at "copies written, the release header is not"
    boot
    opened
    out=$(console release)
    grep -q "trial" <<<"$out" && fail "заголовок выпусков записан раньше копии: $out"
    copies 1
    echo "ok   обрыв между копией и заголовком: выпуска нет, лишняя копия стёрта"
    out=$(send_release k1) || fail "release set: $out"
    off
    boot
    wait_log "chain: starting kernel" 5 || fail "ядро выпуска не запущено: $(shown)"
    opened
    wait_log "token: 11 bytes" 30 || fail "секрет с ядром выпуска: $(shown)"
    copies 2
    out=$(console release cancel) || fail "release cancel: $out"
    cut_at "the release header is written, old copies are not erased"
    boot
    log_lacks "chain: starting kernel" || fail "отменённый выпуск запущен"
    opened
    copies 1
    echo "ok   проба с новым ядром открыла ключ; после отмены и обрыва её копия стёрта"
    out=$(send_release k1) || fail "release set: $out"
    reboot
    opened
    out=$(console release confirm) || fail "release confirm: $out"
    out=$(send_release k2) || fail "release set k2: $out"
    copies 3
    reboot
    opened
    out=$(console release confirm) || fail "release confirm: $out"
    cut_at "the release header is written, old copies are not erased"
    boot
    opened
    copies 2
    echo "ok   подтверждён выпуск с другим ядром: копия прежнего стёрта и после обрыва"
    console release rollback >"$work/rollback.txt" 2>&1 &
    cut_at "copies written, the release header is not"
    boot
    opened
    grep -q "trial" <<<"$(console release)" && fail "откат записан раньше копии"
    copies 2
    out=$(console release rollback) || fail "release rollback: $out"
    copies 3
    reboot
    k1=$(sha256sum "$work/k1.kernel" | cut -c1-12)
    wait_log "chain: starting kernel $k1" 5 || fail "откат запустил не прежнее ядро: $(shown)"
    opened
    echo "ok   откат: прежнему ядру копия записана заново, обрыв её не портит"
fi

if part image; then
    # Машина стоит, пока образ собирается: здоровая проба подтвердилась бы сама,
    # и копию прежнего ядра стёрли бы.
    off
    # Другой образ — собранный как положено: закрытых секретов в нём нет.
    SEAL=1 image two
    grep -aq "$(cat "$secrets/audit/key")\|from-the-image\|vault/key\|host_ed25519" "$work/two.ramdisk" && fail "секреты в образе с SEAL=1"
    grep -aq "from-the-image" "$work/one.ramdisk" || fail "проверка секретов в образе не видит их и без SEAL=1"
    image=$work/two.img
    WSOS_EXPECT_ERROR="vault: ERROR: the vault key does not open" boot
    wait_log "vault: ERROR: the vault key does not open: no copy of the key for this boot" 5 || fail "другой образ открыл ключ: $(shown)"
    retry 60 console status >/dev/null || fail "SSH запертой машины не отвечает: $(shown)"
    [[ $(state) == "locked True unhealthy" ]] || fail "status: $(state)"
    revoked "на запертой машине"
    [[ $(host_of) != "$host" && $(host_of) != "$image_host" ]] || fail "ключ хоста запертой машины: $(host_of)"
    out=$(run_ssh secret set app token <<<"x") && fail "secret set на запертой машине: $out"
    out=$(send_release k1 2>&1) && fail "release set на запертой машине: $out"
    grep -q "vault recover first" <<<"$out" || fail "release set: $out"
    out=$(console key add "$(cat "$keys/release.pub")") && fail "key add на запертой машине: $out"
    grep -q "vault recover first" <<<"$out" || fail "key add на запертой машине: $out"
    out=$(random_hex | run_ssh vault recover) && fail "чужой запасной ключ принят: $out"
    log_lacks "token: " || fail "программа запущена без секрета"
    # Сделанное с консоли без ключа остаётся, когда он открылся.
    revoke_locked locked
    # Каждая команда действует, но говорит кодом выхода, что до тома не дошло.
    for command in "signal bad-request soft_at 37" "env set app LOCKED=yes" "quarantine once"; do
        out=$(console "$command") && fail "$command на запертой машине обещает сохранённое: $out"
        grep -q "code: not-saved" <<<"$out" || fail "$command на запертой машине: $out"
    done
    out=$(run_ssh vault recover <<<"${spare^^}") || fail "vault recover: $out"
    wait_log "token: 11 bytes" 30 || fail "программа не дождалась ключа: $(shown)"
    [[ $(state) == "sealed True ok" ]] || fail "status после ключа: $(state); $(shown)"
    log_has "audit: journal on" || fail "журнал после ключа: $(shown)"
    copies 3
    kept() { # kept КОГДА
        revoked "$1"
        revoked "$1" locked
        grep -q "soft_at.*37" <<<"$(console state export)" || fail "порог $1: $(console state export)"
        grep -q "LOCKED" <<<"$(console env)" || fail "окружение $1: $(console env)"
        grep -q "^once " <<<"$(console quarantine)" || fail "карантин $1: $(console quarantine)"
    }
    kept "после запасного ключа"
    reboot
    opened
    [[ $(host_of) == "$host" ]] || fail "ключ хоста после запасного ключа: $(host_of)"
    kept "после запасного ключа и перезагрузки"
    out=$(console quarantine lift once --same-release) || fail "quarantine lift: $out"
    echo "ok   другой образ: машина заперта и доступна; запасной ключ вернул всё, копии — под новый образ"

    console volume export --system >"$work/backup.tar" || fail "volume export"
    tar tf "$work/backup.tar" >"$work/backup.txt"
    grep -q "wsos/vault$" "$work/backup.txt" || fail "в выгрузке нет секретов: $(cat "$work/backup.txt")"
    grep -q "vault-key" "$work/backup.txt" && fail "копии ключа — в выгрузке"
    # Тот же образ на другой машине: значения PCR те же, а копии прежнего TPM не
    # открываются. Запасной ключ запечатывает их заново — и до следующей загрузки.
    other_tpm() {
        off
        stop_tpm
        start_tpm "$work/$1" || fail "swtpm: $(cat "$work/$1/log")"
    }
    other_tpm tpm2
    WSOS_EXPECT_ERROR="vault: ERROR: the vault key does not open" boot
    retry 60 console status >/dev/null || fail "SSH не отвечает: $(shown)"
    [[ $(state) == "locked True unhealthy" ]] || fail "другой TPM: $(state)"
    out=$(run_ssh vault recover <<<"$spare") || fail "vault recover с другим TPM: $out"
    wait_log "token: 11 bytes" 30 || fail "программа с другим TPM: $(shown)"
    [[ $(state) == "sealed True ok" ]] || fail "другой TPM после запасного ключа: $(state); $(shown)"
    reboot
    opened
    [[ $(host_of) == "$host" ]] || fail "ключ хоста с другим TPM: $(host_of)"
    wait_log "token: 11 bytes" 30 || fail "секрет с другим TPM: $(shown)"
    echo "ok   другой TPM: запасной ключ открыл всё, после перезагрузки ключ открывается сам"

    other_tpm tpm3
    WSOS_EXPECT_ERROR="vault: ERROR: the vault key does not open" boot
    retry 60 console status >/dev/null || fail "SSH не отвечает: $(shown)"
    [[ $(state) == "locked True unhealthy" ]] || fail "другой TPM: $(state)"
    revoke_locked other-tpm
    out=$(console vault reset) || fail "vault reset: $out"
    [[ $(state) == "locked True unhealthy" ]] || fail "vault reset без confirm: $(state)"
    out=$(console vault reset confirm) || fail "vault reset confirm: $out"
    [[ $(state) == "sealed False unhealthy" ]] || fail "после vault reset: $(state)"
    revoked "после vault reset"
    revoked "после vault reset" locked
    revoked "после vault reset" other-tpm
    # Доставка всего каталога; ключ хоста — только с верным отпечатком.
    deliver() {
        WSOS_KNOWN_HOSTS=$keys/pinned WSOS_SSH_KEY=$keys/client WSOS_SSH_PORT=$((HOST_PORT + 1)) \
            HOST_FINGERPRINT=${1:-} tools/secrets-send.sh 127.0.0.1 "$secrets" 2>&1
    }
    echo "second" >"$secrets/program/app/token"
    out=$(deliver) && fail "secrets-send без отпечатка: $out"
    out=$(deliver "$image_host") && fail "secrets-send с чужим отпечатком: $out"
    out=$(deliver "$(host_of)") || fail "secrets-send: $out"
    grep -q "запасной ключ не забран" <<<"$out" || fail "secrets-send: $out"
    out=$(deliver "$image_host") && fail "secrets-send: закреплён не тот ключ, что в отпечатке: $out"
    grep -q "закреплён $(host_of), ожидался" <<<"$out" || fail "secrets-send, закреплённый ключ: $out"
    wait_log "token: 6 bytes" 30 || fail "программа после vault reset: $(shown)"
    log_has "audit: journal on" || fail "журнал после secrets-send: $(shown)"
    reboot
    opened
    wait_log "token: 6 bytes" 30 || fail "секрет после vault reset: $(shown)"
    revoked "после vault reset и перезагрузки" other-tpm
    # Выгрузка машины с другим ключом: данные принимаются, её служебные файлы — нет.
    out=$(run_ssh volume import --replace --system <"$work/backup.tar") || fail "volume import: $out"
    grep -q "system files are from a machine with another vault key" <<<"$out" || fail "volume import: $out"
    retry 60 gone || fail "после volume import QEMU не остановился"
    qemu=
    boot
    opened
    wait_log "token: 6 bytes" 30 || fail "секрет после volume import: $(shown)"
    echo "ok   другой TPM: vault reset — новый ключ, прежних секретов нет; secrets-send.sh передал их заново"
fi

if part lost; then
    off
    stop_tpm
    start_tpm "$work/tpm-lost" || fail "swtpm: $(cat "$work/tpm-lost/log")"
    rm -f "$DATA_DISK" "$RELEASE_DISK"
    truncate -s 160M "$DATA_DISK"
    truncate -s 160M "$RELEASE_DISK"
    image=$work/one.img
    boot
    retry 60 console status >/dev/null || fail "SSH не отвечает: $(shown)"
    out=$(run_ssh secret set app token <<<"first-value") || fail "secret set: $out"
    wait_log "token: 11 bytes" 30 || fail "программа не запустилась: $(shown)"
    out=$(console quarantine once) || fail "quarantine: $out"
    reboot
    opened
    grep -q "^once " <<<"$(console quarantine)" || fail "карантин после перезагрузки: $(console quarantine)"
    wait_log "token: 11 bytes" 30 || fail "целый том, а программа не запущена: $(shown)"
    off
    python3 -I - "$DATA_DISK" <<'EOF' || fail "карантина на диске нет"
import re, sys
disk = open(sys.argv[1], "r+b")
found = [m.start() for m in re.finditer(rb"once [0-9a-f]{12,64} [0-9]+", disk.read())]
for at in found:
    disk.seek(at)
    disk.write(b"0")
sys.exit(0 if found else 1)
EOF
    WSOS_EXPECT_ERROR='ERROR: .*\.wsos/quarantine\|no programs started' boot
    wait_log "ERROR: .wsos/quarantine was written on this volume and is lost" 5 || fail "о потере не сказано: $(shown)"
    wait_log "system files of the volume are lost: quarantine.*no programs started" 5 || fail "программы не удержаны: $(shown)"
    opened
    [[ $(state) == "sealed False unhealthy" ]] || fail "status: $(state)"
    log_lacks "token: " || fail "программа запущена без списка карантина"
    out=$(console boot clear --lost) || fail "boot clear --lost: $out"
    wait_log "token: 11 bytes" 30 || fail "потеря принята, а программа не запущена: $(shown)"
    # Испорченные файлы остаются на томе, пока их не запишут заново.
    WSOS_EXPECT_ERROR='ERROR: file \.wsos/' reboot
    opened
    wait_log "token: 11 bytes" 30 || fail "после принятой потери и перезагрузки: $(shown)"
    log_lacks "is lost or changed" || fail "потеря не принята насовсем"
    echo "ok   испорченный файл карантина: программы ждут администратора, boot clear --lost запускает их"

    grep -q "does not remember the state of the volume yet" <<<"$(console vault)" || fail "счётчик уже заведён: $(console vault)"
    off
    python3 -I - "$DATA_DISK" <<'EOF' || fail "двух копий списка на диске нет"
import re, sys
disk = open(sys.argv[1], "r+b")
found = [m.start() for m in re.finditer(rb"files [a-z,-]+\nrules_reset ", disk.read())]
for at in found:
    disk.seek(at)
    disk.write(b"x")
sys.exit(0 if len(found) >= 2 else 1)
EOF
    # Был ли отозван ключ входа, теперь не узнать: SSH тоже выключен. Вторая
    # загрузка читает уже новый список, и потеря в нём записана.
    for when in "" "после перезагрузки"; do
        WSOS_EXPECT_ERROR='ERROR: .*\.wsos/\|ssh: ERROR: disabled: login keys\|no programs started' boot
        wait_log "ERROR: .wsos/index was written on this volume and is lost" 5 || fail "о потере списка не сказано $when: $(shown)"
        wait_log "ssh: ERROR: disabled: login keys on the volume are lost" 5 || fail "SSH включён без списка $when: $(shown)"
        wait_log "system files of the volume are lost: index.*no programs started" 5 || fail "программы не удержаны $when: $(shown)"
        wait_log "$open_log" 5 || fail "ключ не открылся $when: $(shown)"
        sleep 5
        log_lacks "token: " || fail "программа запущена без списка служебных файлов $when"
        off
    done
    log_lacks "WARNING: .wsos/index is ignored" || fail "новый список не записан: $(shown)"
    echo "ok   пропали обе копии списка служебных файлов: ни программ, ни SSH, и после перезагрузки"
fi

if part rollback; then
    off
    stop_tpm
    start_tpm "$work/tpm-rollback" || fail "swtpm: $(cat "$work/tpm-rollback/log")"
    rm -f "$DATA_DISK" "$RELEASE_DISK"
    truncate -s 160M "$DATA_DISK"
    truncate -s 160M "$RELEASE_DISK"
    image=$work/one.img
    del_key() {
        out=$(console key del "$(ssh-keygen -lf "$keys/$1.pub" | cut -d' ' -f2)") || fail "key del $1: $out"
    }
    counted_now() { grep -aq "the TPM remembers the state of the system files from now on" "$log"; }
    boot
    retry 60 console status >/dev/null || fail "SSH не отвечает: $(shown)"
    out=$(run_ssh secret set app token <<<"first-value") || fail "secret set: $out"
    spare=$(console vault spare | head -1)
    del_key other-tpm
    # Команда отвечает после паузы: ждать её — пропустить место обрыва.
    console boot confirm >/dev/null 2>&1 &
    confirm=$!
    cut_at "the counter has a value, the volume does not know it"
    kill "$confirm" 2>/dev/null || true
    wait "$confirm" 2>/dev/null || true
    cp --sparse=always "$DATA_DISK" "$work/pending.img"
    boot
    opened
    out=$(console boot confirm) || fail "boot confirm после обрыва: $out"
    retry 30 counted_now || fail "счётчик не заведён: $(console vault)"
    reboot
    opened
    echo "ok   обрыв посреди заведения счётчика TPM машину не запирает"
    off
    cp --sparse=always "$DATA_DISK" "$work/old.img"
    cp --sparse=always "$work/pending.img" "$DATA_DISK"
    WSOS_EXPECT_ERROR="vault: ERROR: the vault key does not open" boot
    wait_log "the TPM remembers a newer state of the volume" 5 || fail "том без номера принят: $(shown)"
    retry 60 console status >/dev/null || fail "SSH не отвечает: $(shown)"
    [[ $(state) == "locked True unhealthy" ]] || fail "status: $(state)"
    echo "ok   копия тома, снятая до первого номера: машина заперта"
    off
    cp --sparse=always "$work/old.img" "$DATA_DISK"
    boot
    opened
    del_key revoked
    reboot
    opened
    revoked "после перезагрузки"
    echo "ok   счётчик TPM: обычные записи и перезагрузки машину не запирают"
    off
    cp --sparse=always "$work/old.img" "$DATA_DISK"
    WSOS_EXPECT_ERROR="vault: ERROR: the vault key does not open" boot
    wait_log "its system files are not the last ones: the volume is in state" 5 || fail "прежний том принят: $(shown)"
    retry 60 console status >/dev/null || fail "SSH не отвечает: $(shown)"
    [[ $(state) == "locked True unhealthy" ]] || fail "status: $(state)"
    log_lacks "token: " || fail "программа получила секрет с прежнего тома"
    out=$(console allow ssh add 10.0.2.2) || fail "allow ssh на запертой машине: $out"
    out=$(run_ssh vault recover <<<"$spare") || fail "vault recover: $out"
    grep -q "check who may log in" <<<"$out" || fail "vault recover: $out"
    grep -q "SSH access change not confirmed" <<<"$(console rules)" || fail "открытие ключа отменило смену доступа к SSH: $(console rules)"
    out=$(console rules confirm) || fail "rules confirm после открытия ключа: $out"
    wait_log "token: 11 bytes" 30 || fail "программа не дождалась ключа: $(shown)"
    del_key revoked
    reboot
    opened
    revoked "после принятого тома"
    grep -q "allow ssh add 10.0.2.2" <<<"$(console rules)" || fail "подтверждённая смена доступа к SSH пропала: $(console rules)"
    echo "ok   прежняя копия тома: машина заперта, запасной ключ владельца её принимает"

    # Испорчены список отзывов и карантин, а образ другой: проверить том нечем.
    out=$(console quarantine once) || fail "quarantine: $out"
    off
    SEAL=1 image two
    python3 -I - "$DATA_DISK" <<'EOF' || fail "отзывов на диске нет"
import re, sys
disk = open(sys.argv[1], "r+b")
found = [m.start() for m in re.finditer(rb"del ssh-ed25519 |once [0-9a-f]{12,64} [0-9]+", disk.read())]
for at in found:
    disk.seek(at)
    disk.write(b"x")
sys.exit(0 if found else 1)
EOF
    image=$work/two.img
    WSOS_EXPECT_ERROR='ERROR: ' boot
    retry 60 console status >/dev/null || fail "SSH не отвечает: $(shown)"
    [[ $(state) == "locked True unhealthy" ]] || fail "status: $(state)"
    out=$(run_ssh vault recover <<<"$spare") || fail "vault recover: $out"
    for k in revoked other-tpm locked; do revoked "список отзывов пропал" "$k"; done
    for f in keys quarantine; do log_has "ERROR: .wsos/$f was written on this volume and is lost" || fail "о потере $f не сказано: $(shown)"; done
    log_lacks "token: " || fail "программа запущена без списка карантина"
    out=$(console boot clear --lost) || fail "boot clear --lost: $out"
    wait_log "token: 11 bytes" 30 || fail "потеря принята, а программа не запущена: $(shown)"
    # Испорченные файлы остаются на томе, пока их не запишут заново.
    WSOS_EXPECT_ERROR='ERROR: file \.wsos/' reboot
    opened
    for k in revoked other-tpm locked; do revoked "список отзывов пропал, после перезагрузки" "$k"; done
    echo "ok   список отзывов пропал: после запасного ключа входит только тот, кто его ввёл, а программы ждут boot clear --lost"

    off
    rm -f "$DATA_DISK"
    truncate -s 160M "$DATA_DISK"
    WSOS_EXPECT_ERROR="vault: ERROR: the vault key does not open" boot
    wait_log "this TPM has kept a vault key before" 5 || fail "стёртый том сошёл за первую загрузку: $(shown)"
    retry 60 console status >/dev/null || fail "SSH не отвечает: $(shown)"
    out=$(console vault reset confirm) || fail "vault reset confirm: $out"
    reboot
    opened
    echo "ok   стёртый том: машина заперта, vault reset начинает заново"
fi

if part pin && ! python3 -c 'import cryptography' 2>/dev/null; then
    echo "skip sealing pin: нет python3-cryptography"
elif part pin; then
    off
    stop_tpm
    start_tpm "$work/tpm-pin" || fail "swtpm: $(cat "$work/tpm-pin/log")"
    rm -f "$DATA_DISK" "$RELEASE_DISK"
    truncate -s 160M "$DATA_DISK"
    truncate -s 160M "$RELEASE_DISK"
    # Сокет агента — в коротком пути: предел адреса Unix — 108 байт.
    fido=$(mktemp -d)
    timeout 1800 python3 tools/fido-agent.py "$fido" &
    fido_pid=$!
    retry 10 test -f "$fido/key.pub" || fail "программный ключ не запустился"
    mkdir -p "$secrets/ssh"
    cp "$fido/key.pub" "$secrets/ssh/authorized_keys"
    image pin
    rm -r "$secrets/ssh"
    image=$work/pin.img
    hw() { # hw РЕЖИМ — вход ключом устройства
        echo "$1" >"$fido/mode"
        timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
            -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent="$fido/agent.sock" \
            -i "$fido/key.pub" wsos@127.0.0.1 version </dev/null 2>&1
    }
    boot
    retry 60 console status >/dev/null || fail "SSH не отвечает: $(shown)"
    out=$(hw touch) || fail "ключ устройства из образа: $out"
    out=$(console key add "pin=required $(cat "$fido/key.pub")") || fail "key add pin=required: $out"
    out=$(hw touch) && fail "pin=required, а вход без PIN прошёл"
    off
    stop_tpm
    start_tpm "$work/tpm-pin2" || fail "swtpm: $(cat "$work/tpm-pin2/log")"
    WSOS_EXPECT_ERROR="vault: ERROR: the vault key does not open" boot
    retry 60 console status >/dev/null || fail "SSH не отвечает: $(shown)"
    [[ $(state) == "locked "* ]] || fail "status: $(state)"
    out=$(hw touch) && fail "запертая машина забыла требование PIN"
    out=$(hw pin) || fail "запертая машина не пускает с PIN: $out"
    kill "$fido_pid" 2>/dev/null || true
    rm -rf "$fido"
    echo "ok   запертая машина: ключ FIDO2 по-прежнему входит только с PIN"
fi

if part accepted; then
    off
    stop_tpm
    ssh-keygen -q -t ed25519 -N "" -C code -f "$keys/code"
    ssh-keygen -q -t ed25519 -N "" -C loose -f "$keys/loose"
    signed() { # signed ИМЯ КЛЮЧ ЯДРО МАНИФЕСТ: выпуск со своей меткой в файлах
        rm -rf "$work/files"
        cp -r "$ROOTFS" "$work/files"
        echo "$1" >"$work/files/marker"
        wsos_bundle "$work/$1.img" --rootfs "$work/files" --manifest "$4" --kernel "$work/$3.kernel" >/dev/null
        ssh-keygen -q -Y sign -f "$keys/$2" -n wsos-release "$work/$1.img" </dev/null
    }
    { cat "$MANIFEST"; printf '\n[program.evil]\ncommand = ["/bin/app"]\nprofile = "unrestricted"\nrestart = false\n'; } >"$work/wider.toml"
    signed own release k1 "$MANIFEST"
    signed code code k1 "$MANIFEST"
    signed wide loose k2 "$work/wider.toml"
    signed forged code k2 "$work/wider.toml"
    take() { # take ИМЯ: записать выпуск, загрузить его и подтвердить
        out=$(send_release "$1") || fail "release set $1: $out"
        reboot
        wait_log "chain: starting kernel" 5 || fail "ядро выпуска $1 не запущено: $(shown)"
        retry 60 console status >/dev/null || fail "SSH не отвечает: $(shown)"
        out=$(console release confirm) || fail "release confirm $1: $out"
    }
    fresh_disks() { # fresh_disks ИМЯ
        export DATA_DISK=$work/$1-data.img RELEASE_DISK=$work/$1-releases.img
        truncate -s 160M "$DATA_DISK" "$RELEASE_DISK"
    }
    cp "$keys/code.pub" "$secrets/release/code.pub"
    image accepting
    # Образ того, кто пишет диски: рабочий ключ в нём свой, ключ кода — украден.
    cp "$keys/loose.pub" "$secrets/release/ed25519.pub"
    image loose
    cp "$keys/release.pub" "$secrets/release/ed25519.pub"
    rm "$secrets/release/code.pub"

    fresh_disks forged
    image=$work/loose.img
    boot
    retry 60 console status >/dev/null || fail "SSH не отвечает: $(shown)"
    take wide
    take forged
    off

    fresh_disks accepted
    start_tpm "$work/tpm-accepted" || fail "swtpm: $(cat "$work/tpm-accepted/log")"
    image=$work/accepting.img
    boot
    retry 60 console status >/dev/null || fail "SSH не отвечает: $(shown)"
    out=$(run_ssh secret set app token <<<"first-value") || fail "secret set: $out"
    spare=$(console vault spare | head -1)
    take own
    opened
    remembered() { grep -q "the TPM remembers state" <<<"$(console vault)"; }
    retry 30 remembered || fail "счётчик не заведён: $(console vault)"
    off
    cp --sparse=always "$DATA_DISK" "$work/before-code.img"
    boot
    opened
    take code
    opened
    wait_log "token: 11 bytes" 30 || fail "принятый выпуск ключа кода не работает: $(shown)"
    off

    why="release set of this server did not accept it"
    export DATA_DISK=$work/forged-data.img RELEASE_DISK=$work/forged-releases.img
    WSOS_EXPECT_ERROR="$why\|vault: ERROR: the vault key does not open" boot
    wait_log "release: ERROR: .*$why" 5 || fail "поддельная запись о принятом выпуске сошла: $(shown)"
    log_lacks "chain: starting kernel" || fail "запущено ядро выпуска, который сервер не принимал"
    retry 60 console status >/dev/null || fail "SSH не отвечает: $(shown)"
    log_lacks "evil" || fail "запущена программа чужого выпуска"
    off
    echo "ok   подменены оба диска: выпуск ключа кода с поддельной записью о принятии не загружен"

    # Прежний том о выпуске не знает, и машина заперта: принятое помнит TPM.
    export DATA_DISK=$work/accepted-data.img RELEASE_DISK=$work/accepted-releases.img
    cp --sparse=always "$work/before-code.img" "$DATA_DISK"
    WSOS_EXPECT_ERROR="vault: ERROR: the vault key does not open" boot
    wait_log "chain: starting kernel" 5 || fail "принятый выпуск не загружен на запертой машине: $(shown)"
    retry 60 console status >/dev/null || fail "SSH не отвечает: $(shown)"
    [[ $(state) == "locked "* ]] || fail "status: $(state)"
    wait_log "app: waiting for .*token" 30 || fail "программа принятого выпуска не ждёт секрета: $(shown)"
    out=$(run_ssh vault recover <<<"$spare") || fail "vault recover: $out"
    wait_log "token: 11 bytes" 30 || fail "после запасного ключа программа не запущена: $(shown)"
    reboot
    opened
    wait_log "token: 11 bytes" 30 || fail "после перезагрузки: $(shown)"
    echo "ok   принятый выпуск ключа кода работает и на запертой машине, и после запасного ключа"
    export DATA_DISK=$work/data.img RELEASE_DISK=$work/releases.img
fi

if part none; then
    off
    stop_tpm
    rm -f "$DATA_DISK" "$RELEASE_DISK"
    truncate -s 160M "$DATA_DISK"
    truncate -s 160M "$RELEASE_DISK"
    image=$work/one.img
    boot
    wait_log "vault: the vault key is not sealed: no TPM 2.0" 5 || fail "без TPM: $(shown)"
    wait_log "token: 14 bytes" 30 || fail "секрет образа: $(shown)"
    retry 60 console status >/dev/null || fail "SSH не отвечает: $(shown)"
    [[ $(state) == "image False ok" ]] || fail "status: $(state)"
    [[ $(host_of) == "$image_host" ]] || fail "ключ хоста не из образа"
    out=$(console vault spare) && fail "запасной ключ без TPM: $out"
    manifest "$work/required.toml" 'tpm = "required"'
    MANIFEST=$work/required.toml image three
    off
    image=$work/three.img
    WSOS_EXPECT_ERROR='apps: ERROR: tpm = "required"' boot
    wait_log 'apps: ERROR: tpm = "required", but the vault key is not sealed: no TPM 2.0: no programs started' 30 || fail "tpm = required: $(shown)"
    retry 60 console status >/dev/null || fail "SSH не отвечает: $(shown)"
    [[ $(state) == "image False unhealthy" ]] || fail "status: $(state)"
    out=$(console run once) && fail "задание запущено без TPM: $out"
    log_lacks "token: " || fail "программа запущена без TPM"
    echo "ok   без TPM: секреты образа, status говорит; tpm = \"required\" — программ нет"
fi
cp "$log" "$work/boot$n.log"
no_panic "$work"/boot*.log || fail "ошибка в логе ядра"
echo "ok   sealing: загрузок $n"
