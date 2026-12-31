#!/usr/bin/env bash
# Хранилище файлов /files (этап 17) в QEMU, manifests/files.toml:
#   - правила: имя при закрытии, неизменяемость, замена, коды ошибок;
#   - области программ: у соседа свой каталог и предел, без права /files нет;
#   - закрытие без close и во время записи, размер и время недописанного файла
#     (userland/c/stored-close.c);
#   - общая позиция и номер дескриптора меняются, пока чтение или передача
#     ждёт диск или сокет (userland/c/shared-position.c);
#   - загрузка через Bun больше, чем памяти под файлы, всеми способами записи,
#     чтение потоком и отдача (sendfile) десятков файлов сразу;
#   - сброс машины посреди записи: закрытые файлы целы, незакрытых нет.
#   TOTAL_MIB  сколько загрузить (256; критерий плана — 1024)
#   MEMORY     память машины (1G: под файлы в памяти — четверть)
#   FILES_BUS  blk (по умолчанию), scsi или nvme
# Сбой на каждой записи фиксации — files/tests/store.rs.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip files: нет $BUN"; exit 0; }
source tools/env.sh
export HOST_PORT=${HOST_PORT:-19880} FILES_BUS=${FILES_BUS:-blk}
source tools/qemu-server.sh
total=${TOTAL_MIB:-256}
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
ln -s /files/uploads "$rootfs/app/uploads" # ссылка выпуска в хранилище
mkdir -p out
work=$(mktemp -d out/test-files.XXXXXX)
keys=$(mktemp -d)
for key in host_ed25519 client; do ssh-keygen -q -t ed25519 -N '' -f "$keys/$key"; done
cp "$keys/client.pub" "$keys/authorized_keys"
gcc -Wall -Wextra -Werror -static -O2 userland/c/stored-close.c -o "$rootfs/bin/stored-close" -pthread
gcc -Wall -Wextra -Werror -static -O2 userland/c/shared-position.c -o "$rootfs/bin/shared-position" -pthread
{
    cat manifests/files.toml
    printf '\n[job.closes]\ncommand = ["/bin/stored-close"]\nprofile = "unrestricted"\nthreads = 4\ndata = "app"\nfiles = true\nconsole = true\n'
    for where in files tmp; do
        printf '\n[job.position-%s]\ncommand = ["/bin/shared-position", "/%s"]\nprofile = "unrestricted"\nthreads = 4\ndata = "app"\nfiles = true\nconsole = true\n' $where $where
    done
} >"$work/files.toml"
truncate -s 160M "$work/data.img"
truncate -s $((total * 2 + 256))M "$work/files.img"
export WSOS_SSH_DIR=$keys ROOTFS=$rootfs MANIFEST=$work/files.toml MEMORY=${MEMORY:-1G} CPU=max \
    TIMEOUT=300 APP_PORT=3000 DATA_DISK=$work/data.img FILES_DISK=$work/files.img MACHINE=q35
if [[ $FILES_BUS == nvme ]]; then
    export SECRETS=$work/config
    mkdir -p "$SECRETS/storage"
    printf '*\nWSOS-FILES\n1\nformat\n' >"$SECRETS/storage/nvme-files"
fi
app=http://127.0.0.1:$((HOST_PORT + 2))
get() { curl --silent --show-error --fail-with-body --max-time "${2:-120}" "$app$1"; }
put() { curl --silent --show-error --fail-with-body --max-time 300 --upload-file "$1" "$app/up/$2"; }
# Без KVM шифрование SSH отдаёт меньше 1 МБ/с.
import_s=300
[[ ${WSOS_QEMU_ACCEL:-auto} != tcg && -w /dev/kvm ]] || import_s=1800
console() {
    timeout 120 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes \
        -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
cleanup() {
    kill -9 ${qemu:-} 2>/dev/null || true
    wait ${qemu:-} 2>/dev/null || true
    rm -rf "${keys:?}" "${work:?}"
}
trap cleanup EXIT
boot() {
    local img=out/test-files-app.img
    if [[ ! -e $work/built ]]; then
        WSOS_TEST_ROUTES=1 WSOS_TRUST_GATEWAY=1 OUT=$img tools/build.sh >"$work/build.log" 2>&1 ||
            { tail -20 "$work/build.log"; exit 1; }
        touch "$work/built"
    fi
    start_server files "$img"
    trap cleanup EXIT
    for ((i = 0; i < 180; i++)); do
        (($(grep -ac 'files app listening' "$log") == 3)) && return
        sleep 1
    done
    fail "программы не запустились: $(tail -4 "$log")"
}
reset() {
    kill -9 "$qemu"
    wait "$qemu" 2>/dev/null || true
    cat "$log" >>"$work/all.log"
}

boot
log_has "files: .*blank disk formatted" || fail "диск не размечен: $(grep -a 'files:\|volume:' "$log")"
log_has "volume: .*/data" || fail "том не смонтирован"
out=$(get /rules 180) || fail "/rules: $out"
[[ $out == ok ]] || fail "правила: $out"
echo "ok   $FILES_BUS: имя при закрытии, неизменяемость, замена, каталоги, коды ошибок"

# Области. Соседние программы — на портах 3001 и 3002.
out=$(console files) || fail "files: $out"
[[ $out == *"app: 0 names"* && $out == *"other: 0 names"*"20 names, 8 MiB"* && $out != *none:* ]] || fail "области: $out"
for k in 1 2; do
    qmp human-monitor-command "{\"command-line\": \"hostfwd_add n0 tcp:127.0.0.1:$((HOST_PORT + 4 + k))-10.0.2.15:$((3000 + k))\"}" >/dev/null ||
        fail "hostfwd_add"
done
near() { curl --silent --max-time 120 "http://127.0.0.1:$((HOST_PORT + 4 + $1))$2"; }
get "/fs?op=mkdir&a=/files/uploads" >/dev/null || fail "mkdir"
get "/fs?op=writeFile&a=/app/uploads/mine&b=x" >/dev/null || fail "запись через ссылку выпуска"
[[ $(get "/fs?op=readdir&a=/files/uploads") == mine ]] || fail "ссылка выпуска ведёт не туда"
[[ $(near 1 "/fs?op=readdir&a=/files") == "" ]] || fail "соседу видны чужие файлы"
[[ $(near 1 "/fs?op=exists&a=/files/../files/app/uploads/mine" | head -1) != true ]] || fail "чужая область по пути"
out=$(near 1 "/fill?kb=1000")
[[ $out == "8 ENOSPC" ]] || fail "предел объёма соседа: $out"
out=$(near 1 /names)
[[ $out == "12 ENOSPC" ]] || fail "предел имён соседа: $out"
out=$(near 2 "/fs?op=readdir&a=/files")
[[ $out == ENOENT ]] || fail "без права /files: $out"
get "/fs?op=unlink&a=/files/uploads/mine" >/dev/null && get "/fs?op=rmdir&a=/files/uploads" >/dev/null || fail "удаление"
echo "ok   $FILES_BUS: у программ свои области и пределы, без права /files нет, ссылка выпуска ведёт в хранилище"

get "/fs?op=writeFile&a=/files/shared.txt&b=shared" >/dev/null || fail "запись shared.txt"
out=$(console run reader) || fail "reader: $out; $(grep -a 'readonly:' "$log" | tail -1)"
log_has "readonly: /files/shared.txt only reads" || fail "reader: $(grep -a 'readonly:' "$log" | tail -1)"
get "/fs?op=unlink&a=/files/shared.txt" >/dev/null || fail "удаление shared.txt"
echo "ok   $FILES_BUS: data_read_only: задание читает чужой файл, а изменить /files не может"

# Медленный диск: запись ждёт его, и close успевает прийти посреди неё.
throttle() {
    qmp block_set_io_throttle "{\"device\": \"files\", \"bps\": 0, \"bps_rd\": ${2:-0}, \"bps_wr\": $1, \"iops\": 0, \"iops_rd\": 0, \"iops_wr\": 0}" >/dev/null ||
        fail "block_set_io_throttle"
}
throttle $((32 << 20))
out=$(console run closes) || true # какие проверки не прошли, видно в логе
log_has "stored: done" 200 || fail "closes: $out; $(grep -a 'stored:' "$log" | tail -3)"
throttle 0
log_has "stored: every close kept its file" 1 || fail "closes: $(grep -ao 'stored: .*' "$log" | sort | uniq -c)"
echo "ok   $FILES_BUS: close_range, dup2 и close во время записи сохраняют файл или сообщают об отказе"

for where in files tmp; do
    throttle $((32 << 20)) $((2 << 20))
    out=$(console run position-$where) || true
    log_has "position: done" 300 || fail "position-$where: $out; $(grep -a 'position:' "$log" | tail -3)"
    throttle 0
    log_has "position: /$where: every call kept its file and place" 1 || fail "position-$where: $(grep -ao 'position: .*' "$log" | sort | uniq -c)"
done
[[ $(grep -ao 'position: /files read: [0-9]* of 8 met' "$log") != *" 0 of"* ]] || fail "position: ни одно чтение не ждало диск"
echo "ok   $FILES_BUS: lseek, dup2 и второй вызов посреди чтения и передачи не портят данные и позицию"

# Загрузки: всеми способами, файлы разной длины; сверка — по sha256.
ways=(write writer stream sync copy temp)
sizes=(0 1 4095 4096 65535 65536 65537 262144 262145 1000003)
i=0
for way in "${ways[@]}"; do
    for size in "${sizes[@]}"; do
        head -c "$size" /dev/urandom >"$work/s$i"
        out=$(put "$work/s$i" "s$i?way=$way" 2>&1) || fail "загрузка $size байт, $way: $out"
        i=$((i + 1))
    done
done
small=$i
curl --silent --fail --max-time 60 -F "file=@$work/s9;filename=x" "$app/form" >/dev/null || fail "/form"
same() { # same ИМЯ ФАЙЛ
    [[ $(get "/sum/$1" 300) == "$(sha256sum <"$2" | cut -d' ' -f1)" ]]
}
same form-x "$work/s9" || fail "multipart: содержимое"
for ((i = 0; i < small; i++)); do
    same "s$i" "$work/s$i" || fail "s$i: не то, что загружено"
    get "/get/s$i" | cmp -s - "$work/s$i" || fail "s$i: отдано не то"
done
echo "ok   $FILES_BUS: $small файлов от 0 до 1 МБ шестью способами записи и multipart: содержимое то же"

part=32
# Без copy: он идёт через /tmp, а это память.
big_ways=(write writer stream sync temp)
count=$((total / part))
started=$SECONDS
for ((i = 0; i < count; i++)); do
    head -c ${part}M /dev/urandom >"$work/big$i"
    put "$work/big$i" "big$i?way=${big_ways[$((i % ${#big_ways[@]}))]}" >"$work/put" 2>&1 || fail "загрузка big$i: $(cat "$work/put") $(grep -a 'app\[\|files:' "$log" | tail -3)"
done
echo "     $total МиБ за $((SECONDS - started)) с"
reads=$(metric files_reads) billed=$(metric user_cpu_disk_us)
for ((i = 0; i < count; i++)); do same "big$i" "$work/big$i" || fail "big$i: не то, что загружено"; done
reads=$(($(metric files_reads) - reads)) billed=$(($(metric user_cpu_disk_us) - billed))
# Сумма каждой порции в 64 КиБ — на счёт программы: быстрее микросекунды её не проверить.
((reads > 0 && billed > reads)) || fail "на счёт программы за $reads порций /files с диска — $billed мкс"
(($(metric files_errors) == 0)) || fail "files_errors $(metric files_errors)"
echo "ok   $FILES_BUS: $total МиБ загружены при MEMORY=$MEMORY и прочитаны, суммы те же"

# Десятки файлов сразу: строки «адрес файл». По процессу curl на ответ: с
# `--parallel` curl изредка на минуту оставлял принятое непрочитанным. 503 —
# очередь шлюза полна: без KVM ответы идут секундами, клиент повторяет.
fetch_all() {
    xargs -P 40 -n 2 sh -c 'curl --silent --show-error --fail --retry 8 --max-time 400 -o "$2" "$1"' sh <"$1"
}
cfg=$work/curl.cfg
: >"$cfg"
for ((k = 0; k < 4; k++)); do
    for ((i = 0; i < small; i += 3)); do
        printf '%s/get/s%d %s/g%d-%d\n' "$app" "$i" "$work" "$k" "$i" >>"$cfg"
    done
    for ((i = k; i < count && i < k + 4; i++)); do
        printf '%s/get/big%d %s/gb%d-%d\n' "$app" "$i" "$work" "$k" "$i" >>"$cfg"
    done
done
fetch_all "$cfg" ||
    fail "параллельное чтение: $(console metrics | grep -E '^(conn_|gw_|files_|req_|tcp_)[a-z0-9_]* [1-9]' | tr '\n' ' ') $(tail -60 "$log" | grep -av metrics: | tail -15)"
for ((k = 0; k < 4; k++)); do
    for ((i = 0; i < small; i += 3)); do cmp -s "$work/g$k-$i" "$work/s$i" || fail "параллельно: s$i"; done
    for ((i = k; i < count && i < k + 4; i++)); do cmp -s "$work/gb$k-$i" "$work/big$i" || fail "параллельно: big$i"; done
done
rm -f "$work"/g*-*
echo "ok   $FILES_BUS: $(wc -l <"$cfg") ответов в 40 соединений: содержимое то же"

# Отдача входной точкой по X-Accel-Redirect: целиком, диапазоном, по тегу.
send() { curl --silent --max-time 300 -D "$work/head" -o "$work/body" "$@"; }
gw=$app
send "$gw/send/big0" || fail "/send"
cmp -s "$work/body" "$work/big0" || fail "X-Accel-Redirect: не тот файл: $(head -3 "$work/head")"
grep -qi '^content-disposition: attachment' "$work/head" || fail "заголовок программы пропал"
grep -qi 'x-accel' "$work/head" && fail "X-Accel-Redirect виден клиенту"
grep -qi '^x-content-type-options: nosniff' "$work/head" && grep -qi '^content-security-policy: sandbox' "$work/head" ||
    fail "файл посетителя не изолирован: $(cat "$work/head")"
etag=$(tr -d '\r' <"$work/head" | awk 'tolower($1) == "etag:" { print $2 }')
[[ -n $etag ]] || fail "нет ETag"
send -H "Range: bytes=65530-1000000" "$gw/send/big0"
grep -q '^HTTP/1.1 206' "$work/head" || fail "Range: $(head -1 "$work/head")"
dd if="$work/big0" bs=64K iflag=skip_bytes,count_bytes skip=65530 count=934471 status=none | cmp -s - "$work/body" || fail "Range: не те байты"
send -H "If-None-Match: $etag" "$gw/send/big0"
grep -q '^HTTP/1.1 304' "$work/head" || fail "If-None-Match: $(head -1 "$work/head")"
send "$gw/send/nothing"
grep -q '^HTTP/1.1 404' "$work/head" || fail "нет файла: $(head -1 "$work/head")"
send --path-as-is "$gw/send/..%2f..%2fdata%2fapp"
grep -q '^HTTP/1.1 404' "$work/head" || fail "путь наружу: $(head -1 "$work/head")"
send -I "$gw/send/big0"
grep -qi "^content-length: $((part << 20))" "$work/head" || fail "HEAD: $(head -3 "$work/head")"
(($(metric gw_stored) >= 4)) || fail "gw_stored $(metric gw_stored)"
sed 's|/get/|/send/|' "$cfg" >"$cfg.send"
fetch_all "$cfg.send" ||
    fail "параллельная отдача: $(console metrics | grep -E '^(conn_|gw_|files_)[a-z0-9_]* [1-9]' | tr '\n' ' ')"
for ((k = 0; k < 4; k++)); do
    for ((i = 0; i < small; i += 3)); do cmp -s "$work/g$k-$i" "$work/s$i" || fail "отдача: s$i"; done
    for ((i = k; i < count && i < k + 4; i++)); do cmp -s "$work/gb$k-$i" "$work/big$i" || fail "отдача: big$i"; done
done
rm -f "$work"/g*-*
echo "ok   $FILES_BUS: входная точка шлёт файлы по X-Accel-Redirect: Range, ETag, HEAD, 404, 40 соединений сразу"

# Сброс посреди записи: медленная загрузка, незакрытый дескриптор и поток
# коротких файлов, каждый подтверждён ответом.
get "/hold?name=held" >/dev/null || fail "/hold"
curl --silent --max-time 300 --limit-rate 2M --upload-file "$work/big0" "$app/up/torn" >/dev/null 2>&1 &
slow=$!
(for ((n = 0; ; n++)); do
    put "$work/s$((n % small))" "ack$n?way=${ways[$((n % ${#ways[@]}))]}" >/dev/null 2>&1 || exit
    echo "$n" >>"$work/acked"
done) &
flow=$!
sleep 8
reset
kill "$slow" "$flow" 2>/dev/null || true
wait "$slow" "$flow" 2>/dev/null || true
acked=$(tail -1 "$work/acked")
boot
names=$(get /ls)
grep -q '^\(held\|torn\) ' <<<"$names" && fail "незакрытые файлы видны: $(grep '^held\|^torn' <<<"$names")"
for ((n = 0; n <= acked; n++)); do same "ack$n" "$work/s$((n % small))" || fail "ack$n потерян или испорчен"; done
for ((i = 0; i < count; i++)); do same "big$i" "$work/big$i" || fail "big$i после сброса"; done
for ((i = 0; i < small; i++)); do same "s$i" "$work/s$i" || fail "s$i после сброса"; done
echo "ok   $FILES_BUS: сброс посреди записи: $((acked + 1)) подтверждённых файлов и все прежние целы, незакрытых нет"

# Копии: приёмник забирает только новое; возврат — на машину без файлов.
backup() {
    python3 -I tools/files-backup.py "$1" ${2:+"$2"} "$work/copies" --port "$((HOST_PORT + 1))" --key "$keys/client" \
        --ssh "ssh -F /dev/null -o StrictHostKeyChecking=no -o LogLevel=ERROR" --known-hosts "$keys/known"
}
out=$(backup pull wsos@127.0.0.1 2>&1) || fail "копия: $out"
before=$(get /ls)
put "$work/s9" "new%201%25?way=write" >/dev/null || fail "файл с пробелом и %"
get "/fs?op=unlink&a=/files/s8" >/dev/null || fail "unlink s8"
out=$(backup pull wsos@127.0.0.1 2>&1) || fail "вторая копия: $out"
[[ $out == *"новых 1, убрано 0" ]] || fail "вторая копия не только новое: $out"
for ((i = 0; i < count; i++)); do
    key=$(awk -v p="app/big$i" '$4 == p { print $1 }' "$(ls "$work"/copies/*.list | head -1)")
    cmp -s "$work/copies/objects/$key" "$work/big$i" || fail "копия big$i"
done
for k in fs?op=unlink\&a=/files/s9 fs?op=unlink\&a=/files/s7; do get "/$k" >/dev/null; done
first=$(basename "$(ls "$work"/copies/*.list | head -1)" .list)
out=$(python3 -I tools/files-backup.py tar "$work/copies" "$first" | timeout "$import_s" ssh -F /dev/null -p "$((HOST_PORT + 1))" \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile="$keys/known" -o LogLevel=ERROR -o BatchMode=yes \
    -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 files import) || fail "files import: $out"
get "/fs?op=unlink&a=/files/new%201%25" >/dev/null || fail "unlink нового"
[[ $(get /ls) == "$before" ]] || fail "после возврата имена другие: $(diff <(get /ls) <(echo "$before") | head -5)"
for ((i = 0; i < small; i++)); do same "s$i" "$work/s$i" || fail "s$i после возврата"; done
out=$(head -c 3000000 "$work/big0" | timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile="$keys/known" -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" \
    wsos@127.0.0.1 files import) && fail "не архив принят"
echo "ok   $FILES_BUS: копия забирает только новые файлы, возврат ставит прежние"

# Удаление возвращает место.
free=$(metric files_free_bytes)
for ((i = 0; i < count; i++)); do get "/fs?op=unlink&a=/files/big$i" >/dev/null || fail "unlink big$i"; done
for ((i = 0; i < 20; i++)); do (($(metric files_free_bytes) >= free + (total << 20))) && break; sleep 1; done
(($(metric files_free_bytes) >= free + (total << 20))) || fail "место не вернулось: $free → $(metric files_free_bytes)"
# Порциями: без KVM диск заполняется минутами, а шлюз ждёт ответа меньше.
out="0 more"
while [[ $out == *" more" ]]; do
    out=$(get "/fill?kb=4096&from=${out%% *}&count=8") || fail "/fill: $out"
done
[[ $out == *" ENOSPC" ]] || fail "переполнение: $out"
same s9 "$work/s9" || fail "s9 после переполнения"
get "/fs?op=unlink&a=/files/fill-0" >/dev/null || fail "удаление на полном диске"
for ((i = 0; i < 10; i++)); do put "$work/s9" after >/dev/null 2>&1 && break; sleep 1; done
same after "$work/s9" || fail "запись после освобождения места"
echo "ok   $FILES_BUS: удаление возвращает место; полный диск — ENOSPC ($out), после удаления пишется снова"

# Диск вырос. У nvme QEMU размера на ходу не меняет: рост — при загрузке.
was=$(stat -c %s "$work/files.img")
if [[ $FILES_BUS == nvme ]]; then
    reset
    truncate -s $((was + (128 << 20))) "$work/files.img"
    boot
    out=$(console files) || fail "files: $out"
    [[ $out == "/files: $(((was >> 20) + 128)) MiB, "* ]] || fail "рост при загрузке: $out"
    same after "$work/s9" || fail "after после роста диска"
    out="/files: $((was >> 20)) -> $(((was >> 20) + 128)) MiB при загрузке"
else
    qmp block_resize "{\"device\": \"files\", \"size\": $((was + (128 << 20)))}" >/dev/null || fail "qmp block_resize"
    out=$(console files grow) || fail "files grow: $out"
    [[ $out == *"-> $(((was >> 20) + 128)) MiB" ]] || fail "files grow: $out"
fi
echo "ok   $FILES_BUS: $out"
reset
grep -aq "EXCEPTION\|panicked\|checksum mismatch\|commit failed" "$work/all.log" && fail "ошибка в логе ядра: $(grep -a 'EXCEPTION\|panicked\|checksum\|commit failed' "$work/all.log" | head -3)"
exit 0
