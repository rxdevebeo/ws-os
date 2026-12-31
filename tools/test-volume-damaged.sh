#!/usr/bin/env bash
# Порча диска тома (аудит 21 декабря 2026, Х-1, Х-2, У-2):
#   - испорчен блок одного файла: том монтируется, этот файл отвечает EIO,
#     остальные читаются, причина — в логе, `status` и метрике; выгрузка
#     доходит до конца без него и отвечает отказом, а не полной копией;
#     записанный заново файл снова цел;
#   - испорченные файл и ссылка не мешают смотреть снимок и вернуться к нему:
#     они остаются как есть, остальное возвращается;
#   - служебный файл, подписанный другим `vault/key`, не принимается:
#     добавленный в него ключ входа не действует;
#   - длина служебного файла, названная диском, больше кучи ядра: файл не
#     читается, остальное работает;
#   - на месте каталога `.wsos` — обычный файл: ядро заменяет его каталогом, и
#     файлы программ и самого ядра записываются как обычно;
#   - не читаются обе копии одного суперблока: ядро называет блоки, диск не
#     трогает и пустой рядом не размечает; копия диска с нулями вместо них
#     монтируется;
#   - испорчены все суперблоки, рядом пустой диск: ядро его не размечает, а
#     уходит в режим восстановления.
#   DATA_BUS — как в tools/test-volume.sh
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/log.sh
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip volume-damaged: нет $BUN"; exit 0; }
source tools/env.sh
mkdir -p out
work=$(mktemp -d out/test-volume-damaged.XXXXXX)
keys=$(mktemp -d)
export HOST_PORT=${HOST_PORT:-19880}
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
    rm -f "${keys:?}"/{host_ed25519,client,second}{,.pub} "${keys:?}/authorized_keys"
    rmdir "${keys:?}"
}
trap cleanup EXIT
fail() {
    echo "FAIL volume-damaged: $*, лог: $log" >&2
    exit 1
}

for key in host_ed25519 client second; do
    ssh-keygen -q -t ed25519 -N '' -f "$keys/$key"
done
cp "$keys/client.pub" "$keys/authorized_keys"
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
mkdir -p "$work/config"/{ssh,vault}
python3 -I tools/ssh-keys.py host-seed "$keys/host_ed25519" >"$work/config/ssh/host_ed25519"
export FIRMWARE=${FIRMWARE:-bios}
image() { # image ФАЙЛ — образ со своим vault/key
    python3 -c 'import secrets; print(secrets.token_hex(32))' >"$work/config/vault/key"
    WSOS_SSH_DIR="$keys" WSOS_TEST_ROUTES=1 OUT="$1" ROOTFS="$rootfs" \
        MANIFEST=manifests/volume.toml SECRETS="$work/config" tools/build.sh >"$work/build.log" 2>&1 ||
        { tail -30 "$work/build.log" >&2; exit 1; }
}
image "$work/wsos.img"
image "$work/other.img"

data=$work/data.img
blank=$work/blank.img
truncate -s 256M "$data" "$blank"

marker() {
    for ((i = 0; i < 900; i++)); do
        grep -aq -- "$1" "$log" 2>/dev/null && return
        kill -0 "$vm" 2>/dev/null || break
        sleep .2
    done
    fail "нет строки '$1'"
}
boot() { # boot ИМЯ СТРОКА [ОБРАЗ] [ВТОРОЙ_ДИСК]
    log=$work/$1.log
    MACHINE=q35 MEMORY=2G CPU=max APP_PORT=3000 IMG="${3:-$work/wsos.img}" DISK= RELEASE_DISK= \
        DATA_DISK="$data" FILES_DISK="${4:-}" tools/qemu.sh </dev/null >"$log" 2>&1 &
    vm=$!
    marker "$2"
}
console() { # console КЛЮЧ КОМАНДА…
    local key=$1
    shift
    timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes \
        -i "$keys/$key" wsos@127.0.0.1 "$@"
}
get() { curl --silent --show-error --max-time 60 "http://127.0.0.1:$((HOST_PORT + 2))$1"; }
# Портит на диске каждое вхождение строки $1.
spoil() {
    python3 -I - "$data" "$1" <<'EOF'
import sys
path, text = sys.argv[1], sys.argv[2].encode()
disk = open(path, "r+b")
raw, at, n = disk.read(), 0, 0
while (at := raw.find(text, at)) >= 0:
    disk.seek(at)
    disk.write(bytes([raw[at] ^ 1]))
    at, n = at + 1, n + 1
sys.exit(0 if n else "строки на диске нет")
EOF
}

ready='volume app listening'
bad=BAD-$(printf 'x%.0s' {1..80})
boot first "$ready"
[[ $(get "/file?name=good.txt&data=good-v1") == ok ]] || fail "good.txt"
[[ $(get "/file?name=bad.txt&data=$bad") == ok ]] || fail "bad.txt"
target=LINK-$(printf 'y%.0s' {1..80})
[[ $(get "/symlink?from=$target&to=/data/link") == ok ]] || fail "symlink"
console client volume snapshot base </dev/null >/dev/null || fail "volume snapshot"
[[ $(get "/file?name=good.txt&data=good-v2") == ok ]] || fail "good.txt v2"
console client key add "$(cat "$keys/second.pub")" </dev/null >/dev/null || fail "key add"
console second version </dev/null >/dev/null || fail "добавленный ключ не действует"
stop

# Другой vault/key: подпись .wsos/keys не сходится.
boot other "$ready" "$work/other.img"
marker "WARNING: .wsos/keys is ignored: its signature does not match"
console second version </dev/null >/dev/null 2>&1 && fail "ключ из файла с чужой подписью действует"
grep -q "volume-files-refused\|without a valid signature" <<<"$(console client status </dev/null)" || fail "status молчит о непринятом файле"
stop
echo "ok   служебный файл с чужой подписью не принят, ключ из него не действует"

spoil "$bad" || fail "порча bad.txt"
spoil "$target" || fail "порча ссылки"
boot damaged "$ready"
marker "ERROR: file .*bad.txt: .*answers EIO"
[[ $(get "/read?name=good.txt") == good-v2 ]] || fail "good.txt не читается"
out=$(get "/read?name=bad.txt")
[[ $out == *EIO* ]] || fail "bad.txt вместо EIO: $out"
console second version </dev/null >/dev/null || fail "подписанный файл ключей не принят своим ядром"
out=$(console client status </dev/null)
grep -q "bad.txt" <<<"$out" || fail "status молчит об испорченном файле: $out"
grep -q "^vol_damaged_files 1$" <<<"$(curl --silent --max-time 5 "http://127.0.0.1:$HOST_PORT/metrics")" || fail "нет vol_damaged_files 1"
console client volume export </dev/null >"$work/export.tar" && fail "выгрузка без испорченных файлов ответила успехом"
marker "the archive is complete, but 2 files are damaged on the disk and are not in it: .*bad.txt"
exported() { curl --silent --max-time 5 "http://127.0.0.1:$HOST_PORT/metrics" | awk '$1 ~ /vol_export_time_seconds$/ { print $2 }'; }
[[ $(exported) == 0 ]] || fail "неполная выгрузка отмечена как сделанная: $(exported)"
list=$(tar -tf "$work/export.tar") || fail "архив не читается"
grep -q "good.txt" <<<"$list" || fail "в архиве нет good.txt: $list"
grep -q "bad.txt\|link" <<<"$list" && fail "в архиве испорченный файл или ссылка: $list"
list=$(console client volume ls .apps/app base </dev/null) || fail "снимок с испорченной ссылкой не открыть: $list"
grep -q "good.txt" <<<"$list" || fail "volume ls снимка: $list"
echo "ok   испорченный файл отвечает EIO, остальной том работает, выгрузка доходит до конца и отвечает отказом"
out=$(console client volume restore base </dev/null) || fail "volume restore: $out"
stop

boot restored "$ready"
marker "ERROR: file .*bad.txt: .*answers EIO"
console second version </dev/null >/dev/null || fail "служебные файлы ядра вернулись вместе с файлами программ"
[[ $(get "/read?name=good.txt") == good-v1 ]] || fail "good.txt не вернулся к снимку: $(get "/read?name=good.txt")"
[[ $(get "/read?name=bad.txt") == *EIO* ]] || fail "bad.txt после возврата к снимку: $(get "/read?name=bad.txt")"
echo "ok   возврат к снимку: целое возвращено, испорченное — как было"
[[ $(get "/file?name=bad.txt&data=bad-v2") == ok ]] || fail "bad.txt не записать заново"
stop

boot again "$ready"
log_lacks "answers EIO" || fail "файл всё ещё испорчен"
[[ $(get "/read?name=bad.txt") == bad-v2 ]] || fail "bad.txt после записи заново"
stop
echo "ok   файл, записанный заново, снова цел"

system_file() { cargo run -q -p wsos-store --example system_file --target-dir "$WSOS_TARGET_DIR/host" -- "$data" "$@"; }
system_file configs $((512 << 20)) || fail "длинный служебный файл не создан"
boot long "$ready"
marker "ERROR: file .wsos/configs: longer than a file of the kernel may be"
[[ $(get "/read?name=good.txt") == good-v1 ]] || fail "good.txt рядом с длинным служебным файлом"
console second version </dev/null >/dev/null || fail "остальные служебные файлы не приняты"
stop
echo "ok   служебный файл длиннее кучи ядра: он не прочитан, том и вход работают"

system_file ||
    fail "каталог .wsos не заменён файлом"
boot sysfile "$ready"
[[ $(get "/read?name=good.txt") == good-v1 ]] || fail "good.txt рядом с файлом .wsos"
[[ $(get "/file?name=good.txt&data=good-v3") == ok ]] || fail "good.txt не записать: на месте .wsos файл"
out=$(console client key add "$(cat "$keys/second.pub")" </dev/null) || fail "key add, когда на месте .wsos файл: $out"
grep -qi "not saved" <<<"$out" && fail "служебный файл не записан: $out"
stop
boot sysdir "$ready"
[[ $(get "/read?name=good.txt") == good-v3 ]] || fail "запись рядом с файлом .wsos пропала"
console second version </dev/null >/dev/null || fail "служебный файл, записанный вместо файла .wsos, пропал"
stop
echo "ok   файл на месте каталога .wsos заменён каталогом, том записывается"

original=$data
for pair in "0 16384" "1 16385"; do
    export DATA_UNREAD=$pair
    before=$(sha256sum <"$data")
    boot "unread-${pair%% *}" "recovery mode" "$work/wsos.img" "$blank"
    marker "blocks ${pair% *} and ${pair#* } of 4096 bytes cannot be read"
    log_lacks "blank disk formatted" || fail "пустой диск размечен"
    stop
    unset DATA_UNREAD
    [[ $(sha256sum <"$data") == "$before" ]] || fail "на диск с нечитаемыми блоками что-то записано"
    # То же, что `dd conv=noerror,sync` из docs/DATA.md.
    data=$work/copy.img
    cp "$original" "$data"
    for block in $pair; do
        dd if=/dev/zero of="$data" bs=4096 count=1 seek="$block" conv=notrunc status=none
    done
    boot "copy-${pair%% *}" "$ready"
    [[ $(get "/read?name=good.txt") == good-v[13] ]] || fail "копия диска: good.txt не читается"
    [[ $(get "/file?name=good.txt&data=good-v4") == ok ]] || fail "копия диска: запись"
    stop
    data=$original
done
echo "ok   обе копии суперблока не читаются: блоки названы, диск не тронут, его копия работает"

# Все суперблоки: метка цела, сумма — нет.
python3 -I - "$data" <<'EOF'
import sys
disk = open(sys.argv[1], "r+b")
for block in (0, 1, 16384, 16385):
    disk.seek(block * 4096)
    assert disk.read(8) in (b"WSOSST01", b"WSOSST02"), block
    disk.seek(block * 4096 + 100)
    byte = disk.read(1)
    disk.seek(-1, 1)
    disk.write(bytes([byte[0] ^ 1]))
EOF
boot lost "recovery mode" "$work/wsos.img" "$blank"
marker "ERROR: .*blank, but not formatted"
log_lacks "blank disk formatted" || fail "пустой диск размечен"
stop
python3 -I - "$blank" <<'EOF' || fail "на пустой диск что-то записано"
import sys
disk = open(sys.argv[1], "rb")
while chunk := disk.read(1 << 24):
    if chunk.count(0) != len(chunk):
        sys.exit(1)
EOF
echo "ok   том повреждён, рядом пустой диск: он не размечен, машина в режиме восстановления"
rm -rf "${work:?}"
