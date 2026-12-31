#!/usr/bin/env bash
# Ошибки диска хранилища /files в QEMU (tools/nbd-power.py): после неудачной
# записи или сброса диск вправе забыть и записанное раньше, поэтому каждый
# файл, который ещё не сохранён, отвечает на fsync ошибкой:
#   - файл, чьи порции записались, а не удалась запись другого;
#   - файл, у которого сбой пришёлся на любую запись или сброс фиксации, — и по
#     имени, когда об ошибке закрытия программа не узнала (Bun.write), и когда
#     по нему остался прежний файл;
#   - диск забыл каталог посреди фиксации, потому что не удалась запись чужого
#     файла: перенос не подтверждается, пока он не сохранён;
#   - записанный заново сохраняется и переживает сбой питания;
#   - не записалась замена, а имя уже у другого файла: ошибка — не его;
#   - files import после ошибки диска пишет файл заново, а не считает его
#     готовым; каталог поверх файла и порча посреди архива — отказ со счётом
#     файлов, которые уже на месте.
#   FILES_BUS  blk (по умолчанию) или scsi
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip files-faults: нет $BUN"; exit 0; }
source tools/env.sh
export HOST_PORT=${HOST_PORT:-19980} FILES_BUS=${FILES_BUS:-blk}
source tools/qemu-server.sh
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
mkdir -p out
work=$(mktemp -d out/test-files-faults.XXXXXX)
keys=$(mktemp -d)
for key in host_ed25519 client; do ssh-keygen -q -t ed25519 -N '' -f "$keys/$key"; done
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
nbd_port=$((HOST_PORT + 20))
truncate -s 256M "$work/files.img"
cat >"$work/m.toml" <<'TOML'
[program.app]
command = ["/bin/bun", "/app/filestore.js"]
profile = "bun"
port = 3000
files = true
TOML
export ROOTFS=$rootfs MANIFEST=$work/m.toml MEMORY=${MEMORY:-1G} CPU=max TIMEOUT=300 APP_PORT=3000 \
    FILES_DISK=nbd:127.0.0.1:$nbd_port DISK= RELEASE_DISK= DATA_DISK= MACHINE=q35
app=http://127.0.0.1:$((HOST_PORT + 2))
qemu=
nbd=
stop() {
    kill -9 $qemu $nbd 2>/dev/null || true
    wait $qemu $nbd 2>/dev/null || true
    qemu=
    nbd=
}
cleanup() {
    stop
    rm -rf "${work:?}" "${keys:?}"
}
trap cleanup EXIT
ctl() { python3 -I tools/nbd-power.py ctl $((nbd_port + 1)) "$@"; }
counter() { ctl stats | python3 -c 'import json, sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"; }
get() { curl --silent --show-error --max-time 120 "$app$1"; }
put() { curl --silent --show-error --max-time 120 --upload-file "$1" "$app/up/$2"; }
same() { [[ $(get "/sum/$1") == "$(sha256sum <"$2" | cut -d' ' -f1)" ]]; }
import() { # import АРХИВ — files import
    timeout 120 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 files import <"$1" 2>&1
}
boot() {
    python3 -I tools/nbd-power.py "$work/files.img" "$nbd_port" $((nbd_port + 1)) >"$work/nbd.log" 2>&1 &
    nbd=$!
    for ((i = 0; i < 300; i++)); do ctl stats >/dev/null 2>&1 && break; sleep .1; done
    ((i < 300)) || fail "nbd-power: $(tail -n1 "$work/nbd.log")"
    start_server files-faults "$img"
    trap cleanup EXIT
    for ((i = 0; i < 180; i++)); do
        grep -aq 'files app listening' "$log" && return
        sleep 1
    done
    fail "программа не запустилась: $(tail -4 "$log")"
}
# Один отказ случился: иначе проверка ничего не проверила.
hit() {
    local now
    now=$(counter errors)
    ((now == errors + 1)) || fail "$1: отказов диска $((now - errors)), а не один"
    errors=$now
}

img=out/test-files-faults-app.img
WSOS_TEST_ROUTES=1 WSOS_TRUST_GATEWAY=1 OUT=$img tools/build.sh >"$work/build.log" 2>&1 ||
    { tail -20 "$work/build.log"; exit 1; }
boot
errors=0
head -c 1000003 /dev/urandom >"$work/new"
head -c 5000 /dev/urandom >"$work/small"
head -c 5000 /dev/urandom >"$work/old"

# Порции файла held на диске (сброса ещё не было), а запись другого не удалась.
[[ $(get "/hold?name=held") == ok ]] || fail "/hold"
was=-1
for ((i = 0; i < 60; i++)); do
    now=$(counter write)
    ((now == was)) && break
    was=$now
    sleep 1
done
ctl fail write 1 >/dev/null
out=$(put "$work/new" "other?way=sync")
hit "запись"
[[ $out == EIO ]] || fail "файл, который не записался: $out"
out=$(get /held)
[[ $out == EIO ]] || fail "fsync файла, записанного до ошибки диска: $out"
out=$(get "/ls")
[[ $out != *held* && $out != *other* ]] || fail "имена потерянных файлов: $out"
[[ $(put "$work/new" "other?way=sync") == ok ]] && same other "$work/new" || fail "запись после ошибки"
echo "ok   $FILES_BUS: не удалась запись одного файла: недописанный рядом тоже не сохранён"

# Замена не записалась, а под её именем уже другой файл: он сохранён, и чужая
# ошибка ему не достаётся.
[[ $(put "$work/old" "page?way=sync") == ok ]] || fail "запись page"
[[ $(get "/hold?name=page") == ok ]] || fail "/hold page"
was=-1
for ((i = 0; i < 60; i++)); do
    now=$(counter write)
    ((now == was)) && break
    was=$now
    sleep 1
done
[[ $(put "$work/small" "next?way=sync") == ok ]] || fail "запись next"
out=$(get "/moved?from=next&to=page")
[[ $out == ok ]] || fail "перенос на место page: $out"
ctl fail write 1 >/dev/null
out=$(put "$work/new" "other?way=sync")
hit "запись при замене"
[[ $out == EIO ]] || fail "файл, который не записался при замене: $out"
out=$(get /held)
[[ $out == EIO ]] || fail "fsync замены, записанной до ошибки диска: $out"
out=$(get /saved/page)
[[ $out == ok ]] && same page "$work/small" || fail "файл, занявший имя, получил чужую ошибку: $out"
echo "ok   $FILES_BUS: ошибка замены не достаётся файлу, который занял её имя"

# files import.
python3 -I - "$work" <<'PY'
import io, sys, tarfile
def tar(name, entries):
    with tarfile.open(f"{sys.argv[1]}/{name}.tar", "w", format=tarfile.USTAR_FORMAT) as t:
        for path, data in entries:
            f = tarfile.TarInfo(path)
            f.mtime = 1_000_000_000
            if data is None:
                f.type, f.mode = tarfile.DIRTYPE, 0o755
                t.addfile(f)
            else:
                f.size = len(data)
                t.addfile(f, io.BytesIO(data))
small = open(f"{sys.argv[1]}/small", "rb").read()
tar("again", [("app/again", small)])
tar("over", [("app/first", small), ("app/again", None)])
tar("bad", [("app/second", small), ("app/third", small)])
with open(f"{sys.argv[1]}/bad.tar", "r+b") as f:
    f.seek(512 + 5120)  # заголовок второго файла: имя не сходится с суммой
    f.write(b"X")
PY
sleep 1
ctl fail flush 1 >/dev/null
out=$(import "$work/again.tar") && fail "files import при ошибке диска: $out"
hit "сброс при files import"
[[ $out == *"app/again: "*"0 files of the archive are in place"* ]] || fail "ошибка диска не говорит, сколько файлов на месте: $out"
out=$(import "$work/again.tar") || fail "повтор files import: $out"
out=$(get /saved/again)
[[ $out == ok ]] && same again "$work/small" || fail "повтор files import не записал файл заново: $out"
out=$(import "$work/over.tar") && fail "каталог поверх файла: $out"
[[ $out == *"app/again: a directory in the archive, but a file here"*"1 files of the archive are in place"* ]] || fail "каталог поверх файла: $out"
out=$(import "$work/bad.tar") && fail "испорченный архив: $out"
[[ $out == *"bad archive"*"1 files of the archive are in place"* ]] || fail "испорченный архив: $out"
same first "$work/small" && same second "$work/small" || fail "файлы до отказа не на месте"
echo "ok   $FILES_BUS: files import: повтор после ошибки диска пишет заново, отказ называет, сколько файлов на месте"

# Отказ на каждом шаге сохранения; об ошибке закрытия Bun.write молчит.
[[ $(put "$work/old" "doc?way=write") == ok ]] || fail "запись doc"
steps=0
for kind in write flush; do
    for ((skip = 0; skip < 12; skip++)); do
        sleep 0.2
        ctl fail "$kind" 1 "$skip" >/dev/null
        out=$(put "$work/small" "doc?way=write")
        if [[ $(counter errors) == "$errors" ]]; then
            # Операций меньше, чем пропусков: шаги кончились.
            ctl fail "$kind" 0 >/dev/null
            [[ $out == ok ]] || fail "$kind без отказа: $out"
            break
        fi
        hit "$kind $skip"
        [[ $out == EIO ]] || fail "отказ $kind после $skip удачных: fsync ответил $out"
        # Имя ведёт к одному из двух целых файлов.
        same doc "$work/small" || same doc "$work/old" || fail "doc после отказа $kind $skip"
        [[ $(put "$work/small" "doc?way=write") == ok ]] || fail "повтор после отказа $kind $skip"
        steps=$((steps + 1))
    done
    ((skip > 0 && skip < 12)) || fail "$kind: шагов $skip"
done
same doc "$work/small" || fail "doc после повторов"
echo "ok   $FILES_BUS: отказ на любой из $steps операций сохранения — EIO от fsync по имени, записанный заново сохранён"

# Загрузка идёт порциями, а сброс кэша посреди фиксации переноса ждёт одну из
# них, теряет вместе с ней блоки каталога и отвечает удачей.
head -c 40000000 /dev/urandom >"$work/big"
curl --silent --max-time 120 --limit-rate 4M --upload-file "$work/big" "$app/up/big?way=sync" >"$work/big.out" 2>&1 &
load=$!
sleep 2
ctl lose-in-flush 65536 >/dev/null
moved=$(get "/moved?from=doc&to=moved")
hit "потеря посреди фиксации"
(($(counter lost) > 0)) || fail "диск ничего не забыл: проверять нечего"
# Ошибка — имя ещё не сохранено: программа повторяет.
[[ $moved != EIO ]] || moved=$(get "/saved/moved")
[[ $moved == ok ]] || fail "перенос: $moved"
# Питание пропадает сразу после подтверждения.
ctl cut 1 >/dev/null
kill "$load" 2>/dev/null || true
wait "$load" 2>/dev/null || true
stop
boot
errors=0
[[ $(cat "$work/big.out") != ok* ]] || fail "файл с потерянной порцией сохранён"
same moved "$work/small" && same other "$work/new" || fail "сохранённое потеряно: $(get /ls)"
out=$(get /ls)
[[ $out != *held* && $out != *big* && $out != *doc* ]] || fail "лишние имена: $out"
! grep -aq "damaged\|EXCEPTION\|panicked" "$log" || fail "хранилище: $(grep -a 'damaged\|EXCEPTION\|panicked' "$log" | head -3)"
echo "ok   $FILES_BUS: каталог, забытый посреди фиксации, записан снова; после сбоя питания сохранённое цело"
