#!/usr/bin/env bash
# Шифрование дисков /data, /db и /files (encrypt = true; kernel/src/storage.rs,
# kernel/src/volume/open.rs) в QEMU со swtpm:
#   first     питание пропало между ключом и разметкой тома: разметка
#             продолжена; программы ждут, пока не взят запасной ключ, и
#             запускаются сами; после перезагрузки данные на месте; на снятых
#             дисках нет ни имён, ни строк программы, ни лога; питание пропадает
#             посреди работы;
#   archive   выгрузка с --system содержит служебные файлы, загрузка архива
#             меняет и данные, и их;
#   recover   другой TPM: данных нет, программ нет, служебное пишется; запасной
#             ключ — перезагрузка, и все три диска открыты;
#   reset     vault reset предупреждает о потере данных и начинает с пустого
#             тома; диски /db и /files под прежним ключом не открываются и не
#             размечаются;
#   plain     флаг на нешифрованном томе: программ нет, данные выгружаются;
#             убранный флаг оставляет шифрованный том рабочим;
#   none      без TPM пустые диски не размечаются.
#   PARTS     какие части выполнить (все; archive, recover и reset продолжают
#             first)
# Нужны swtpm и OVMF, как у tools/test-sealing.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
command -v swtpm >/dev/null || { echo "skip encrypt: нет swtpm"; exit 0; }
source tools/env.sh
source tools/qemu-server.sh
source tools/swtpm.sh
PARTS=${PARTS:-first archive recover reset plain none}
export FIRMWARE=uefi PROFILE=${PROFILE:-release} WSOS_TEST_ROUTES=1 WSOS_TRUST_GATEWAY=1 FEATURES=seal-cut-test

mkdir -p out
work=$(mktemp -d out/test-encrypt.XXXXXX)
keys=$(mktemp -d)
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

for key in host_ed25519 client; do ssh-keygen -q -t ed25519 -N "" -f "$keys/$key"; done
cp "$keys/client.pub" "$keys/authorized_keys"
# Ключа выпусков в образе нет: под них ядро взяло бы последний пустой диск.
mkdir -p "$work/secrets" "$work/rootfs/bin"
cargo build -q -p wsos-userland --target x86_64-unknown-none --release --target-dir "$WSOS_TARGET_DIR"
cp "$WSOS_TARGET_DIR/x86_64-unknown-none/release/disks" "$work/rootfs/bin/app"

export WSOS_SSH_DIR=$keys ROOTFS=$work/rootfs SECRETS=$work/secrets MEMORY=1G CPU=max DISK= TIMEOUT=240
image() { # image ИМЯ [СТРОКИ]: образ с такими строками в начале манифеста
    cat >"$work/$1.toml" <<TOML
volume = true
${2:-}

[program.app]
command = ["/bin/app", "/data", "/db", "/files"]
profile = "unrestricted"
db = true
files = true
TOML
    MANIFEST=$work/$1.toml OUT=$work/$1.img tools/build.sh >"$work/build-$1.txt" 2>&1 ||
        { tail -20 "$work/build-$1.txt" >&2; fail "сборка $1"; }
}
disks() { # disks ИМЯ: пустые диски
    export DATA_DISK=$work/$1-data.img DB_DISK=$work/$1-db.img FILES_DISK=$work/$1-files.img
    rm -f "$DATA_DISK" "$DB_DISK" "$FILES_DISK"
    truncate -s 200M "$DATA_DISK" "$DB_DISK" "$FILES_DISK"
}
run_ssh() {
    timeout "${WAIT:-90}" ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes \
        -i "$keys/client" wsos@127.0.0.1 "$@"
}
console() { run_ssh "$@" </dev/null; }
retry() { # retry СЕКУНД КОМАНДА…
    local n=$1
    shift
    for ((i = 0; i < n * 4; i++)); do
        "$@" && return 0
        sleep .25
    done
    return 1
}
wait_log() { retry "$2" grep -aq "$1" "$log"; }
shown() { grep -a "vault:\|volume:\|db:\|files:\|apps:\|disk\|panic\|EXCEPTION" "$log" | tail -25; }
n=0
boot() { # boot ОБРАЗ
    off
    [[ $n == 0 ]] || cp "$log" "$work/boot$n.log"
    n=$((n + 1))
    start_server encrypt "$work/$1.img"
    trap cleanup EXIT
}
gone() { ! kill -0 "$qemu" 2>/dev/null; }
# Машина перезагружается сама или по команде: QEMU с -no-reboot выходит.
after_reboot() {
    retry 60 gone || fail "перезагрузки нет: $(shown)"
    qemu=
    boot "$1"
}
answers() { retry 60 console status >/dev/null || fail "SSH не отвечает: $(shown)"; }
code() { # code КОД: причина в status
    console status --json | python3 -I -c 'import json,sys; v=json.load(sys.stdin); sys.exit(sys.argv[1] not in [p["code"] for p in v["problems"]])' "$1"
}
encrypted() { console status --json | python3 -I -c 'import json,sys; print(*sorted(json.load(sys.stdin)["vault"]["encrypted"]))'; }
app() { # app СЛОВО: программа отработала, у всех трёх дисков — written или found
    wait_log "disks: done" 60 || fail "программа не отработала: $(shown)"
    for d in data db files; do log_has "disk /$d: $1" || fail "/$d не $1: $(shown)"; done
}
idle() { log_lacks "disk /" || fail "программа запущена: $(shown)"; }
wants=$'tpm = "required"\nencrypt = true'
part() { [[ " $PARTS " == *" $1 "* ]]; }

image on "$wants"
image sealed 'tpm = "required"'
start_tpm "$work/tpm" || fail "swtpm: $(cat "$work/tpm/log")"

if part first; then
    disks main
    WSOS_READY_LOG="volume: test: the keys are on the disk" boot on
    off
    WSOS_EXPECT_ERROR="spare key is not taken" boot on
    answers
    log_has "blank disk formatted, encrypted" || fail "разметка не продолжена: $(shown)"
    [[ $(encrypted) == "/data /db /files" ]] || fail "шифрованы: $(encrypted)"
    code disk-encryption || fail "status не просит запасной ключ: $(console status)"
    idle
    echo "ok   обрыв между ключом и разметкой: разметка продолжена; без запасного ключа программ нет"
    spare=$(console vault spare | head -1)
    app written
    out=$(console env set app COLOR=green-plain) || fail "env set: $out"
    out=$(console reboot) || fail "reboot: $out"
    after_reboot on
    app found
    code disk-encryption && fail "причина осталась: $(console status)"
    grep -q "green-plain" <<<"$(console env)" || fail "env после перезагрузки: $(console env)"
    off
    for d in "$DATA_DISK" "$DB_DISK" "$FILES_DISK"; do
        for text in customers-of-the-shop "very secret line" "disks: done"; do
            grep -aq -- "$text" "$d" && fail "«$text» открыто на $d"
        done
    done
    # Проверка видит открытое: настройки лежат без шифра, об этом сказано в документах.
    grep -aq "green-plain" "$DATA_DISK" || fail "поиск по диску не видит и открытого"
    boot on
    app found
    echo "ok   запасной ключ взят — программа запустилась сама; данные пережили перезагрузку и обрыв, на дисках их не видно"
fi

if part archive; then
    console volume export --system >"$work/backup.tar" || fail "volume export"
    tar tf "$work/backup.tar" >"$work/backup.txt"
    grep -q "customers-of-the-shop" "$work/backup.txt" || fail "в выгрузке нет данных: $(cat "$work/backup.txt")"
    grep -q "\.wsos/env$" "$work/backup.txt" || fail "в выгрузке нет служебных файлов: $(cat "$work/backup.txt")"
    grep -q "vault-key" "$work/backup.txt" && fail "в выгрузке — копии ключа"
    console env set app COLOR=red >/dev/null || fail "env set"
    out=$(run_ssh volume import --replace --system <"$work/backup.tar") || fail "volume import: $out; $(shown)"
    after_reboot on
    app found
    grep -q "green-plain" <<<"$(console env)" || fail "служебные файлы архива не вернулись: $(console env)"
    echo "ok   архив: и данные, и служебные файлы возвращаются одной фиксацией"
fi

if part recover; then
    off
    stop_tpm
    start_tpm "$work/tpm2" || fail "swtpm"
    WSOS_EXPECT_ERROR="vault key does not open\|encrypted\|no programs" boot on
    answers
    idle
    [[ -z $(encrypted) ]] || fail "диски открыты без ключа: $(encrypted)"
    out=$(console volume export) && fail "выгрузка запертого тома"
    grep -q "not open" <<<"$out" || fail "выгрузка запертого тома: $out"
    out=$(run_ssh vault recover <<<"$spare") || fail "vault recover: $out"
    grep -q "rebooting" <<<"$out" || fail "vault recover: $out"
    after_reboot on
    app found
    [[ $(encrypted) == "/data /db /files" ]] || fail "шифрованы: $(encrypted)"
    echo "ok   другой TPM: диски заперты; запасной ключ и перезагрузка возвращают всё"
fi

if part reset; then
    off
    stop_tpm
    start_tpm "$work/tpm3" || fail "swtpm"
    WSOS_EXPECT_ERROR="vault key does not open\|encrypted\|no programs" boot on
    answers
    out=$(console vault reset) || fail "vault reset: $out"
    grep -q "ALL DATA OF THE PROGRAMS IS LOST" <<<"$out" || fail "vault reset не предупреждает: $out"
    out=$(console vault reset confirm) || fail "vault reset confirm: $out; $(shown)"
    WSOS_EXPECT_ERROR="encrypted\|spare key is not taken" after_reboot on
    answers
    log_has "blank disk formatted, encrypted" || fail "том не размечен заново: $(shown)"
    log_has "the disk of /db is encrypted, and the vault key does not open it" || fail "/db: $(shown)"
    log_has "the disk of /files is encrypted, and the vault key does not open it" || fail "/files: $(shown)"
    console vault spare >/dev/null || fail "vault spare"
    sleep 3
    idle
    echo "ok   vault reset: том пуст и под новым ключом, чужие диски не тронуты, программ нет"
fi

if part plain; then
    off
    stop_tpm
    start_tpm "$work/tpm4" || fail "swtpm"
    disks plain
    boot sealed
    answers
    spare=$(console vault spare | head -1)
    app written
    off
    grep -aq "very secret line" "$DATA_DISK" || fail "поиск по диску не видит открытых данных"
    # Другой образ: TPM отдаёт ключ только после запасного.
    WSOS_EXPECT_ERROR="is not encrypted\|no programs\|vault key does not open" boot on
    answers
    out=$(run_ssh vault recover <<<"$spare") || fail "vault recover: $out"
    grep -q "rebooting" <<<"$out" && fail "перезагрузка, хотя закрытых дисков нет: $out"
    code disk-encryption || fail "status: $(console status)"
    idle
    console volume export >"$work/plain.tar" || fail "volume export"
    tar tf "$work/plain.tar" | grep -q "customers-of-the-shop" || fail "данных нет в выгрузке"
    off
    # Новый диск, загрузка архива; потом флаг убран.
    disks moved
    # TPM помнит, что ключ уже был: без vault reset пустой том не размечается.
    WSOS_EXPECT_ERROR="vault key does not open\|encrypt = true\|no programs" boot on
    answers
    log_has "the blank disk of /data is not formatted" || fail "причина: $(shown)"
    out=$(console vault reset confirm) || fail "vault reset confirm: $out; $(shown)"
    WSOS_EXPECT_ERROR="spare key is not taken" after_reboot on
    answers
    [[ $(encrypted) == "/data /db /files" ]] || fail "новые диски: $(encrypted)"
    out=$(run_ssh volume import <"$work/plain.tar") || fail "volume import: $out; $(shown)"
    WSOS_EXPECT_ERROR="spare key is not taken" after_reboot on
    answers
    idle
    spare=$(console vault spare | head -1)
    wait_log "disk /data: found" 60 || fail "данные не переехали: $(shown)"
    WSOS_EXPECT_ERROR="vault key does not open\|encrypted\|no programs" boot sealed
    answers
    out=$(run_ssh vault recover <<<"$spare") || fail "vault recover: $out"
    after_reboot sealed
    answers
    [[ $(encrypted) == "/data /db /files" ]] || fail "без флага шифрованы: $(encrypted)"
    wait_log "disk /data: found" 60 || fail "данные не переехали: $(shown)"
    echo "ok   флаг на открытом диске: программ нет, данные выгружаются и переезжают; без флага шифрованный том работает"
fi

if part none; then
    off
    stop_tpm
    disks none
    WSOS_EXPECT_ERROR="encrypt = true\|tpm = " boot on
    answers
    log_has "this machine cannot keep the key of the disks" || fail "причина: $(shown)"
    idle
    off
    for d in "$DATA_DISK" "$DB_DISK" "$FILES_DISK"; do
        cmp -s -n 209715200 "$d" /dev/zero || fail "$d размечен без TPM"
    done
    echo "ok   без TPM: диски не тронуты, причина названа, программ нет"
fi
cp "$log" "$work/boot$n.log"
no_panic "$work"/boot*.log || fail "ошибка в логе ядра"
echo "ok   encrypt: загрузок $n"
