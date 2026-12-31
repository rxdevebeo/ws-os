#!/usr/bin/env bash
# Хранилище баз /db в QEMU, manifests/db.toml:
#   - правила POSIX: запись по любому месту, усечение, удаление и замена
#     открытого файла, каталоги, коды ошибок;
#   - случайные вызовы против образца в памяти, в несколько потоков;
#   - области программ: у соседа свой каталог и предел, без права /db нет;
#   - общая позиция и номер дескриптора меняются, пока передача ждёт сокет
#     (userland/c/shared-position.c);
#   - data_read_only: задание читает чужое /db, но не меняет и не
#     блокирует;
#   - файл больше памяти машины: подряд, вразброс, снова подряд;
#   - кэш занимает свободную память: файл больше доли кэша второй раз читается
#     из памяти, а программе она возвращается без отказов;
#   - SQLite: WAL и журнал отката, переводы в несколько потоков, VACUUM;
#   - выгрузка на ходу: база в архиве цела и не старше начала выгрузки,
#     уступает место программам; загрузка заменяет области;
#   - сбой питания посреди записи (tools/nbd-power.py): подтверждённые
#     транзакции целы, база и прежние файлы не повреждены; рост диска;
#   - диск сбросился посреди фиксации: ошибка записи одного блока забирает и
#     страницы, записанные до него, — повтор пишет их снова.
# Части независимы, у каждой свой диск и своя машина:
#   tools/test-db.sh [rules] [sqlite] [big] [cache] [cut] [copy] [power] [lose]   без имён — все
# Одновременно — в разных копиях репозитория и с разными HOST_PORT.
#   BIG_MIB  размер большого файла (768; без KVM — 512)
#   ASIDE_MIB  большой файл рядом с базой в copy и power (как BIG_MIB; без
#            KVM — 64: выгрузка по SSH идёт там по 300 КБ/с)
#   MEMORY   память машины, меньше файла (512M; без KVM — 384M)
#   CUTS     сбоев питания (3)
#   FILES_BUS  шина диска: blk (по умолчанию), scsi или nvme
#   RESTORE_S  срок загрузки копии, с (600; без KVM — 3000)
# Без KVM всё идёт минутами: сроки больше сами.
# Сбой на каждой записи фиксации — store/tests/store.rs.
set -euo pipefail
cd "$(dirname "$0")/.."
parts=("$@")
((${#parts[@]})) || parts=(rules sqlite big cache cut copy power lose)
for part in "${parts[@]}"; do
    [[ $part =~ ^(rules|sqlite|big|cache|cut|copy|power|lose)$ ]] || { echo "нет части $part: rules, sqlite, big, cache, cut, copy, power, lose" >&2; exit 2; }
done
source tools/env.sh
export HOST_PORT=${HOST_PORT:-19780}
source tools/qemu-server.sh
big=768 memory=512M aside=
# load_s — запрос, который идёт рядом с выгрузкой, сбоем или другой записью.
vm_s=300 get_s=300 load_s=60 console_s=120 restore_s=600
[[ ${WSOS_QEMU_ACCEL:-auto} != tcg && -w /dev/kvm ]] ||
    { vm_s=7200 get_s=1200 load_s=600 console_s=900 restore_s=3000 big=512 memory=384M aside=64; }
big=${BIG_MIB:-$big}
aside=${ASIDE_MIB:-${aside:-$big}}
rootfs=$(PY_APP=$PWD/userland/python-db PY_PKGS= tools/py-rootfs.sh) || { (($? == 3)) && echo "skip db: нет Python"; exit 0; }
mkdir -p out
work=$(mktemp -d out/test-db.XXXXXX)
keys=$(mktemp -d)
for key in host_ed25519 client; do ssh-keygen -q -t ed25519 -N '' -f "$keys/$key"; done
cp "$keys/client.pub" "$keys/authorized_keys"
gcc -Wall -Wextra -Werror -static -O2 userland/c/shared-position.c -o "$rootfs/usr/bin/shared-position" -pthread
{
    cat manifests/db.toml
    printf '\n[job.position]\ncommand = ["/usr/bin/shared-position", "/db"]\nprofile = "unrestricted"\nthreads = 4\ndata = "app"\ndb = true\nconsole = true\n'
} >"$work/db.toml"
disk=$work/db.img
mib=$((big * 2 + 512))
# Выгрузке нужны не мегабайты, а теснота: два таких файла и немного сверх.
cut_file=256 cut_disk=768
export WSOS_SSH_DIR=$keys ROOTFS=$rootfs MANIFEST=$work/db.toml MEMORY=${MEMORY:-$memory} CPU=max SMP=${SMP:-2} \
    TIMEOUT=$vm_s APP_PORT=3000 FILES_DISK=$disk MACHINE=q35
if [[ ${FILES_BUS:-blk} == nvme ]]; then
    export SECRETS=$work/config
    mkdir -p "$SECRETS/storage"
    printf '*\nWSOS-FILES\n1\nformat\n' >"$SECRETS/storage/nvme-db"
fi
app=http://127.0.0.1:$((HOST_PORT + 2))
nbd=$((HOST_PORT + 8))
get() { curl --silent --show-error --fail-with-body --max-time "${2:-$get_s}" "$app$1"; }
console() {
    timeout "${CONSOLE_S:-$console_s}" ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes \
        -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
cleanup() {
    kill -9 ${qemu:-} ${power:-} 2>/dev/null || true
    wait ${qemu:-} ${power:-} 2>/dev/null || true
    rm -rf "${keys:?}" "${work:?}"
}
trap cleanup EXIT
boot() {
    local img=out/test-db-app.img
    if [[ ! -e $work/built ]]; then
        WSOS_GATEWAY_RESPONSE_TIMEOUT_MS=1200000 WSOS_TEST_ROUTES=1 WSOS_TRUST_GATEWAY=1 PROFILE=${PROFILE:-release} OUT=$img tools/build.sh >"$work/build.log" 2>&1 ||
            { tail -20 "$work/build.log"; exit 1; }
        touch "$work/built"
    fi
    start_server db "$img"
    trap cleanup EXIT
    for ((i = 0; i < 180; i++)); do
        # Своё «listening» программа пишет раньше, чем порт открыт.
        (($(grep -ac 'user: listening on port 300[012]' "$log") == 3)) && return
        sleep 1
    done
    fail "программы не запустились: $(tail -4 "$log")"
}
stop() {
    kill -9 "$qemu" 2>/dev/null || true
    wait "$qemu" 2>/dev/null || true
    cat "$log" >>"$work/all.log"
}
clean() { # в логе нет жалоб хранилища
    log_lacks "db: .*\(ERROR\|failed\|damaged\)" || fail "жалобы хранилища"
    (($(metric db_errors) == 0 && $(metric db_commit_errors) == 0)) || fail "db_errors $(metric db_errors), db_commit_errors $(metric db_commit_errors)"
}

last() { cut -d' ' -f3 <<<"$1"; }
near() { curl --silent --max-time 300 "http://127.0.0.1:$((HOST_PORT + 4 + $1))$2"; }

# Порт соседа 300N — для near.
forward() {
    qmp human-monitor-command "{\"command-line\": \"hostfwd_add n0 tcp:127.0.0.1:$((HOST_PORT + 4 + $1))-10.0.2.15:$((3000 + $1))\"}" >/dev/null ||
        fail "hostfwd_add"
}

moves() {
    while out=$(get "/sqlite?op=move&n=10&threads=2" "$load_s" 2>/dev/null) && [[ $out == ok* ]]; do
        cut -d' ' -f2 <<<"$out" >>"$work/acked"
    done
}

other_load() {
    while get "/model?seed=$RANDOM&n=200&threads=2" "$load_s" >/dev/null 2>&1; do :; done
}

tearing() {
    while get "/torn?op=write&s=2" "$load_s" >/dev/null 2>&1; do :; done
}

restore() {
    timeout "${RESTORE_S:-$restore_s}" ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 db import "$@"
}

# База магазина: n переводов в 4 потока.
shop() {
    out=$(get "/sqlite?op=init&n=20000") || fail "sqlite init: $out"
    [[ $out == "ok wal" ]] || fail "sqlite init: $out"
    out=$(get "/sqlite?op=move&n=$1&threads=4") || fail "sqlite move: $out"
    [[ $out == ok* ]] || fail "sqlite move: $out"
}

# Файл больше памяти и 4000 правок вразброс.
large() {
    out=$(get "/big?op=fill&mib=$big" 1200) || fail "большой файл: $out"
    out=$(get "/big?op=update&mib=$big&n=4000&seed=1" 1200) || fail "правка: $out"
    [[ $out == ok* ]] || fail "правка: $out"
    changes=4000
}

# Машина с пустым диском.
fresh() {
    rm -f "$disk"
    truncate -s "${1:-$mib}M" "$disk"
    boot
    log_has "db: .*blank disk formatted" || fail "диск не размечен: $(grep -a 'db:' "$log")"
}

part_rules() {
    out=$(get /rules) || fail "/rules: $out"
    [[ $out == ok ]] || fail "правила: $out"
    echo "ok   правила: место записи, усечение, замена открытого файла, каталоги, коды ошибок"
    # Рядом есть сосед (other): отрезанное до фиксации прежде копилось в счёте
    # несохранённого, и следующая запись ждала вечно.
    out=$(get "/trimmed?mib=100" 300) || fail "/trimmed: запись после усечения не кончилась: $out"
    [[ $out == ok ]] || fail "/trimmed: $out"
    echo "ok   запись после усечения и fsync не ждёт отрезанного"
    out=$(console run position) || true
    log_has "position: done" 300 || fail "position: $out; $(grep -a 'position:' "$log" | tail -3)"
    log_has "position: /db: every call kept its file and place" 1 || fail "position: $(grep -ao 'position: .*' "$log" | sort | uniq -c)"
    echo "ok   lseek, dup2 и второй sendfile, пока первый ждёт сокет, не портят данные и позицию"
    for seed in 1 2 3; do
        out=$(get "/model?seed=$seed&n=${STEPS:-2500}") || fail "/model: $out"
        [[ $out == ok ]] || fail "случайные вызовы: $out"
    done
    clean
    echo "ok   случайные вызовы в 4 потока сходятся с образцом"

    forward 1
    forward 2
    out=$(near 1 "/fill?rounds=4")
    [[ $out == "24 ENOSPC, 24 ENOSPC, 24 ENOSPC, 24 ENOSPC" ]] || fail "предел соседа: $out"
    out=$(near 1 /unlinked)
    [[ $out == "24 0 24" ]] || fail "место удалённых, но открытых файлов: $out"
    # Имя, которого хранилище не примет, не ложится в очередь фиксации.
    python3 -I - "$work/dots.tar" <<'EOF'
import io, sys, tarfile
with tarfile.open(sys.argv[1], "w", format=tarfile.USTAR_FORMAT) as t:
    f = tarfile.TarInfo("other/../dots")
    f.size = 4
    t.addfile(f, io.BytesIO(b"dots"))
EOF
    out=$(restore --replace --area other <"$work/dots.tar" 2>&1) && fail "путь с .. загружен: $out"
    [[ $out == *"not a plain path"* ]] || fail "путь с ..: $out"
    # Имя в архиве дважды: второй файл молча заменил бы первый.
    python3 -I - "$work" <<'EOF'
import io, sys, tarfile
for name, second in (("files", "f"), ("over", "f/")):
    with tarfile.open(f"{sys.argv[1]}/twice-{name}.tar", "w", format=tarfile.USTAR_FORMAT) as t:
        for path in ("f", second):
            e = tarfile.TarInfo("other/" + path.rstrip("/"))
            if path.endswith("/"):
                e.type, e.mode = tarfile.DIRTYPE, 0o755
                t.addfile(e)
            else:
                e.size = 4
                t.addfile(e, io.BytesIO(b"data"))
EOF
    for name in files over; do
        out=$(restore --replace --area other <"$work/twice-$name.tar" 2>&1) && fail "имя дважды ($name) загружено: $out"
        [[ $out == *"other/f: twice in the archive"* ]] || fail "имя дважды ($name): $out"
    done
    out=$(near 1 "/fill?rounds=1")
    [[ $out == "24 ENOSPC" ]] || fail "фиксация после отвергнутого архива: $out"
    clean
    out=$(near 2 /ls)
    [[ $out == *FileNotFoundError* ]] || fail "без права /db: $out"
    out=$(console db) || fail "db: $out"
    [[ $out == *"app: "*"other: "*"of 24 MiB"* && $out != *none:* ]] || fail "области: $out"
    echo "ok   у программ свои области и предел, место удалённого возвращается, когда он закрыт, без права /db нет"

    out=$(get "/shared?op=make") || fail "/shared make: $out"
    out=$(console run reader) || true
    # Последовательный порт отстаёт от консоли.
    for ((i = 0; i < 30; i++)); do
        grep -aq "job reader: exited" "$log" && break
        sleep 1
    done
    for p in app other; do
        log_has "$p\[[0-9]*\]: release file lock: ok EAGAIN" ||
            fail "flock файла выпуска: $(grep -a 'release file lock' "$log")"
    done
    log_has "reader: only reads" || fail "reader: $out; $(grep -a 'reader: ' "$log" | tail -3)"
    out=$(get "/shared?op=check") || fail "/shared check: $out"
    echo "ok   data_read_only: чужое /db читается, запись и блокировки — EACCES"
}

part_sqlite() {
    out=$(get /rollback) || fail "/rollback: $out"
    [[ $out == "delete 50" ]] || fail "журнал отката: $out"
    shop 200
    echo "     SQLite: 800 переводов в 4 потока с fsync на каждый — $(cut -d' ' -f3 <<<"$out") с"
    [[ $(get "/sqlite?op=vacuum") == ok ]] || fail "VACUUM"
    out=$(get "/sqlite?op=sum")
    [[ $out == "ok 0 800 800" ]] || fail "SQLite: $out"
    clean
    echo "ok   SQLite: WAL, журнал отката, VACUUM, сумма сходится"

    stop
    truncate -s $((mib + 256))M "$disk"
    boot
    log_has "db: .*grown from $mib to $((mib + 256)) MiB" || fail "диск вырос, хранилище нет: $(grep -a 'db:' "$log")"
    [[ $(get "/sqlite?op=sum") == "ok 0 "* ]] || fail "после роста"
    clean
    echo "ok   выросший диск занят целиком"
}

# Сколько МиБ программа прочитала с диска (read) или записала (write) по
# своему /proc/self/io.
disk_mib() { echo $(($(get /io | sed -n "s/^$1_bytes: //p") >> 20)); }

part_big() {
    local wrote read billed
    wrote=$(disk_mib write)
    out=$(get "/big?op=fill&mib=$big" 1200) || fail "большой файл: $out"
    wrote=$(($(disk_mib write) - wrote))
    ((wrote == big)) || fail "/proc/self/io: записано $wrote МиБ из $big"
    echo "     $big МиБ при MEMORY=$MEMORY: запись подряд ${out#ok } с"
    changes=0
    for seed in 1 2; do
        out=$(get "/big?op=update&mib=$big&n=4000&seed=$seed" 1200) || fail "правка: $out"
        [[ $out == ok* ]] || fail "правка: $out"
        changes=$((changes + 4000))
        echo "     4000 правок вразброс с fsync на каждые 500 — ${out#ok } с"
    done
    read=$(disk_mib read) billed=$(metric user_cpu_disk_us)
    out=$(get "/big?op=check&mib=$big" 1200) || fail "чтение: $out"
    read=$(($(disk_mib read) - read)) billed=$(($(metric user_cpu_disk_us) - billed))
    # Суммы каждой страницы — на счёт программы: МиБ быстрее 10 мкс не проверить.
    ((billed > 10 * read)) || fail "на счёт программы за $read МиБ с диска — $billed мкс"
    # Сколько-то лежало в кэше, но не больше памяти машины.
    ((read <= big && read >= big - ${MEMORY%M})) || fail "/proc/self/io: с диска $read МиБ из $big"
    [[ $out == "ok $changes "* ]] || fail "большой файл: $out, правок $changes"
    echo "     чтение подряд — ${out##* } с; $(console metrics | grep '^db_' | tr '\n' ' ')"
    clean
    echo "ok   файл больше памяти: подряд и вразброс, содержимое то же"
}

# Доля кэша — 1/8 памяти (2 ГБ — 250 МиБ), файл — в полтора раза больше.
part_cache() {
    local size=384 before again held kept first
    out=$(get "/big?op=fill&mib=$size" 1200) || fail "большой файл: $out"
    out=$(get "/big?op=check&mib=$size" 1200) || fail "первое чтение: $out"
    [[ $out == "ok 0 "* ]] || fail "первое чтение: $out"
    before=$(metric db_reads) first=$(disk_mib read)
    out=$(get "/big?op=check&mib=$size" 1200) || fail "второе чтение: $out"
    [[ $out == "ok 0 "* ]] || fail "второе чтение: $out"
    again=$(($(metric db_reads) - before)) held=$(metric db_cache_bytes)
    first=$(($(disk_mib read) - first))
    ((first <= size / 100)) || fail "/proc/self/io: второе чтение — $first МиБ с диска"
    ((again < size * 256 / 100)) || fail "второе чтение взяло с диска $again страниц из $((size * 256)), в кэше $((held >> 20)) МиБ"
    # Память нужна программе: 1400 МиБ с кэшем и кучей не помещаются, оставив
    # свободной 1/8. Кэш отдаёт своё, программа и ядро живы.
    out=$(get "/eat?mib=${EAT_MIB:-1400}" 1200) || fail "память программе: $out"
    [[ $out == ok* ]] || fail "память программе: $out"
    for ((i = 0; i < 30; i++)); do
        kept=$(metric db_cache_bytes) || kept=$held
        ((kept < held)) && break
        sleep 1
    done
    ((kept < held)) || fail "кэш не отдал память: $((held >> 20)) МиБ"
    (($(metric frames_reserve_refused) == 0)) || fail "память машины кончилась"
    log_lacks 'app\[[0-9]*\]: .*out of memory\|panicked' || fail "отказ в памяти при занятом кэше"
    out=$(get "/eat?mib=0") && out=$(get "/big?op=check&mib=$size" 1200) || fail "чтение после: $out"
    [[ $out == "ok 0 "* ]] || fail "чтение после: $out"
    clean
    echo "ok   кэш в свободной памяти: $((held >> 20)) МиБ, второе чтение — $again страниц с диска; программе отдано $(((held - kept) >> 20)) МиБ"
}

disk_ready() { # disk_ready ЛОГ — диск nbd-power отвечает
    local i
    for ((i = 0; i < 300; i++)); do
        tools/nbd-power.py ctl $((nbd + 1)) stats >/dev/null 2>&1 && return
        sleep .1
    done
    fail "nbd-power: $(tail -n1 "$1")"
}

# Места на диске меньше, чем снимку выгрузки и новому файлу вместе.
part_cut() {
    local big=$cut_file more=$((cut_disk - cut_file + 120))
    out=$(get "/big?op=fill&mib=$big" 1200) || fail "большой файл: $out"
    # Выгрузка держит место снимка, а приёмник не читает: место нужнее программе.
    # Молчит до конца записи, а не заданное время: без KVM она идёт минутами.
    { CONSOLE_S=1500 console db export || true; } | {
        for ((i = 0; i < 1400; i++)); do [[ -e $work/filled ]] && break; sleep 1; done
        cat
    } >"$work/cut.tar" &
    slow=$!
    sleep 3
    out=$(get "/big?op=fill&mib=$more" 1200) || fail "запись при выгрузке: $out"
    touch "$work/filled"
    wait "$slow" || true
    # Счётчик, а не строка лога: под такой нагрузкой лог теряет строки.
    (($(metric db_exports_cut) == 1)) || fail "снимок не отпущен: $(console db)"
    ! tail -c 1024 "$work/cut.tar" | cmp -s - <(head -c 1024 /dev/zero) || fail "оборванная выгрузка выглядит целой"
    [[ $(get "/big?op=check&mib=$more" 1200) == "ok 0 "* ]] || fail "файл после уступки места"
    out=$(get "/big?op=fill&mib=$big" 1200) || fail "большой файл снова: $out"
    echo "ok   снимок выгрузки отдаёт место программам"
}

# Выгрузка на ходу ключом копий, загрузка на место прежнего.
part_copy() {
    local big=$aside
    shop 50
    large
    echo "[127.0.0.1]:$((HOST_PORT + 1)) $(cat "$keys/host_ed25519.pub")" >"$keys/known"
    copies=$work/copies
    mkdir "$copies"
    before=$(last "$(get "/sqlite?op=sum")")
    (for ((k = 0; k < 400; k++)); do get "/sqlite?op=move&n=10&threads=2" "$load_s" >/dev/null || exit 1; [[ ! -e $work/copied ]] || exit 0; done) &
    flow=$!
    WSOS_SSH_PORT=$((HOST_PORT + 1)) WSOS_SSH_KEY=$keys/client WSOS_KNOWN_HOSTS=$keys/known \
        tools/wsos backups pull wsos@127.0.0.1 "$copies" --store db || fail "выгрузка на ходу не годна"
    touch "$work/copied"
    wait "$flow" || fail "переводы во время выгрузки"
    copy=$(ls "$copies"/*.tar)
    after=$(last "$(get "/sqlite?op=sum")")
    out=$(tools/wsos backups list "$copies" --area app)
    rows=$(grep -o 'shop.sqlite .*log=[0-9]*' <<<"$out" | grep -o '[0-9]*$')
    ((rows >= before && rows < after)) || fail "в копии $rows переводов, до выгрузки $before, после $after: $out"
    (($(metric db_export_time_seconds) > 0)) || fail "db_export_time_seconds"
    out=$(restore <"$copy" 2>&1) && fail "загрузка поверх данных без --replace: $out"
    [[ $out == *"is not empty"* ]] || fail "загрузка без --replace: $out"
    out=$(head -c 50000000 "$copy" | restore --replace 2>&1) && fail "оборванный архив загружен: $out"
    [[ $out == *"cut short"* ]] || fail "оборванный архив: $out"
    [[ $(last "$(get "/sqlite?op=sum")") == "$after" ]] || fail "данные после отказа загрузки"
    out=$(restore --replace --area app <"$copy" 2>&1) || fail "загрузка: $out"
    [[ $out == *rebooting* ]] || fail "загрузка: $out"
    # QEMU с -no-reboot выходит на перезагрузке.
    timeout 120 tail --pid="$qemu" -f /dev/null || fail "машина не перезагрузилась: $(tail -3 "$log")"
    stop
    boot
    out=$(get "/sqlite?op=sum") || fail "после загрузки: $out; $(tail -5 "$log")"
    [[ $out == "ok 0 $rows $rows" ]] || fail "после загрузки: $out, в копии $rows"
    [[ $(get "/big?op=check&mib=$big" 1200) == "ok $changes "* ]] || fail "большой файл после загрузки"
    out=$(console db)
    [[ $out != *"#new"* ]] || fail "остатки загрузки: $out"
    clean
    echo "ok   выгрузка на ходу: база цела ($before..$after, в копии $rows), загрузка вернула её"

    # Область была пуста, но программа завела файл, пока шла загрузка: без
    # --replace он остаётся.
    forward 1
    python3 -I - "$work/slow.tar" <<'EOF'
import io, sys, tarfile
with tarfile.open(sys.argv[1], "w", format=tarfile.USTAR_FORMAT) as t:
    f = tarfile.TarInfo("other/loaded")
    f.size = 4 << 20
    t.addfile(f, io.BytesIO(bytes(f.size)))
EOF
    rm -f "$work/kept"
    { head -c 2097152 "$work/slow.tar"
        for ((i = 0; i < 300; i++)); do [[ -e $work/kept ]] && break; sleep 1; done
        tail -c +2097153 "$work/slow.tar"; } | restore --area other >"$work/slow.out" 2>&1 &
    slow=$!
    sleep 5
    out=$(near 1 "/keep?op=write") || fail "/keep: $out"
    [[ $out == ok ]] || fail "/keep: $out"
    touch "$work/kept"
    wait "$slow" && fail "загрузка стёрла файл, появившийся за её время: $(cat "$work/slow.out")"
    grep -q "is not empty" "$work/slow.out" || fail "загрузка на занятое место: $(cat "$work/slow.out")"
    timeout 120 tail --pid="$qemu" -f /dev/null || fail "машина не перезагрузилась: $(tail -3 "$log")"
    stop
    boot
    forward 1
    out=$(near 1 "/keep?op=read")
    [[ $out == mine ]] || fail "файл, появившийся за время загрузки: $out"
    out=$(console db)
    [[ $out != *"#new"* ]] || fail "остатки загрузки: $out"
    clean
    echo "ok   загрузка без --replace не трогает файлы, появившиеся за её время"

    # Пути наибольшей длины: выгруженное загружается обратно.
    python3 -I - "$work/long.tar" <<'EOF'
import io, sys, tarfile
with tarfile.open(sys.argv[1], "w", format=tarfile.PAX_FORMAT) as t:
    for n in (4091, 4092, 4096):
        path = f"other/{n}"
        while True:
            d = tarfile.TarInfo(path)
            d.type, d.mode = tarfile.DIRTYPE, 0o755
            t.addfile(d)
            if n - len(path) <= 256:
                break
            path += "/" + "d" * min(255, n - len(path) - 3)
        path += "/" + "f" * (n - len(path) - 1)
        assert len(path) == n
        f = tarfile.TarInfo(path)
        f.size = 4
        t.addfile(f, io.BytesIO(b"%04d" % n))
EOF
    for round in 1 2; do
        out=$(restore --replace <"$work/long.tar" 2>&1) || fail "загрузка длинных путей ($round): $out"
        timeout 120 tail --pid="$qemu" -f /dev/null || fail "машина не перезагрузилась: $(tail -3 "$log")"
        stop
        boot
        console db export other >"$work/long.tar" || fail "выгрузка длинных путей"
        [[ $(python3 -I -c 'import sys, tarfile
print(*sorted(len(m.name) for m in tarfile.open(sys.argv[1]) if m.isfile() and int(tarfile.open(sys.argv[1]).extractfile(m.name).read()) == len(m.name)))' "$work/long.tar") == "4091 4092 4096" ]] ||
            fail "длинные пути после загрузки ($round)"
    done
    clean
    echo "ok   пути в 4091, 4092 и 4096 байт загружаются и выгружаются"

    # Тысячи имён: оборванная загрузка убирает за собой, следующая не ждёт, а
    # время файлов — из архива.
    python3 -I - "$work/many.tar" <<'EOF'
import io, sys, tarfile
with tarfile.open(sys.argv[1], "w", format=tarfile.USTAR_FORMAT) as t:
    for i in range(7):
        d = tarfile.TarInfo(f"other/d{i}")
        d.type, d.mode = tarfile.DIRTYPE, 0o755
        t.addfile(d)
    for i in range(3000):
        f = tarfile.TarInfo(f"other/d{i % 7}/f{i}")
        f.size, f.mtime = 5, i and 1_000_000_000 + i  # у первого — начало эпохи
        t.addfile(f, io.BytesIO(b"%05d" % i))
EOF
    out=$(head -c 3000000 "$work/many.tar" | restore --replace 2>&1) && fail "оборванный архив загружен: $out"
    [[ $out == *"cut short"* ]] || fail "оборванный архив: $out"
    out=$(console db)
    [[ $out != *"#new"* ]] || fail "остатки оборванной загрузки: $out"
    out=$(restore --replace <"$work/many.tar" 2>&1) || fail "загрузка тысяч имён: $out"
    timeout 120 tail --pid="$qemu" -f /dev/null || fail "машина не перезагрузилась: $(tail -3 "$log")"
    stop
    boot
    CONSOLE_S=300 console db export other >"$work/many.back" || fail "выгрузка тысяч имён"
    python3 -I - "$work/many.back" <<'EOF' || fail "имена или время после загрузки"
import sys, tarfile
with tarfile.open(sys.argv[1]) as t:
    files = [m for m in t if m.isfile()]
    assert len(files) == 3000, len(files)
    for m in files:
        i = int(t.extractfile(m).read())
        assert m.name == f"other/d{i % 7}/f{i}" and m.mtime == (i and 1_000_000_000 + i), (m.name, m.mtime)
EOF
    clean
    echo "ok   загрузка 3000 имён: оборванная убрана, время файлов сохранено"
}

# Сбой питания: записи после последнего сброса кэша диска теряются в любом
# порядке. Клиент знает, какие переводы подтверждены.
part_power() {
    local big=$aside
    shop 50
    large
    rows=$(last "$(get "/sqlite?op=sum")")
    rows_at=$rows
    echo "$rows" >"$work/acked"
    for ((cut = 1; cut <= ${CUTS:-3}; cut++)); do
        stop
        tools/nbd-power.py "$disk" "$nbd" $((nbd + 1)) >"$work/power.log" 2>&1 &
        power=$!
        disk_ready "$work/power.log"
        FILES_DISK=nbd:127.0.0.1:$nbd boot
        acked=$(tail -1 "$work/acked")
        moves &
        flow=$!
        other_load &
        load=$!
        tearing &
        tears=$!
        sleep $((10 + cut * 3))
        # Сбой — после хотя бы одного подтверждения: на загруженной машине
        # пачка переводов идёт десятки секунд.
        for ((i = 0; i < 180; i++)); do
            (($(tail -1 "$work/acked") > acked)) && break
            kill -0 "$flow" 2>/dev/null || fail "переводы остановились до сбоя $cut"
            sleep 1
        done
        ((i < 180)) || fail "ни одного подтверждённого перевода за 180 с до сбоя $cut"
        lost=$(tools/nbd-power.py ctl $((nbd + 1)) cut-at $((20 + cut * 7)) "$cut")
        wait "$power" 2>/dev/null || true
        power=
        stop
        wait "$flow" "$load" "$tears" 2>/dev/null || true
        acked=$(tail -1 "$work/acked")
        boot
        out=$(get "/sqlite?op=sum") || fail "после сбоя $cut: $out"
        read -r good diff last rows <<<"$out"
        [[ $good == ok && $diff == 0 && $last -ge $acked && $last == "$rows" ]] ||
            fail "после сбоя $cut: $out, подтверждено $acked"
        out=$(get "/big?op=check&mib=$big" 1200)
        [[ $out == "ok $changes "* ]] || fail "большой файл после сбоя $cut: $out"
        out=$(get "/torn?op=check") || fail "записи по 16 КиБ после сбоя $cut: $out"
        [[ $out == ok* ]] || fail "запись в 16 КиБ порвана сбоем $cut: $out"
        clean
        echo "     сбой $cut: $(tail -1 <<<"$lost"), подтверждено переводов $acked, в базе $last"
    done
    ((acked > rows_at)) || fail "под сбой не попало ни одного перевода"
    echo "ok   сбой питания: подтверждённые транзакции целы, база и файлы не повреждены, записи по 16 КиБ не рвутся"
}

# Запись в один блок, когда мегабайт страниц уже на диске, но не сброшен, —
# хвост усечённой страницы: сами страницы идут пачками.
part_lose() {
    local stats
    stop
    tools/nbd-power.py "$disk" "$nbd" $((nbd + 1)) >"$work/lose.log" 2>&1 &
    power=$!
    disk_ready "$work/lose.log"
    FILES_DISK=nbd:127.0.0.1:$nbd boot
    out=$(get "/lost?op=init") || fail "/lost: $out"
    tools/nbd-power.py ctl $((nbd + 1)) lose 4096 2048 >/dev/null
    out=$(get "/lost?op=go") || fail "/lost: $out"
    [[ $out == ok ]] || fail "запись после сброса диска: $out"
    stats=$(tools/nbd-power.py ctl $((nbd + 1)) stats)
    [[ $stats == *'"errors": 1,'* ]] || fail "диск ничего не забыл: проверять нечего: $stats"
    tools/nbd-power.py ctl $((nbd + 1)) cut 1 >/dev/null
    wait "$power" 2>/dev/null || true
    power=
    stop
    boot
    out=$(get "/lost?op=check") || fail "после сброса диска: $out"
    [[ $out == ok ]] || fail "после сброса диска и сбоя питания: $out"
    clean
    echo "ok   диск забыл записанное посреди фиксации: оно записано снова"
}

given=$MEMORY
for part in "${parts[@]}"; do
    since=$SECONDS
    if [[ $part == cache ]]; then
        # Программе хватает своего предела на всю память машины.
        sed '0,/^db_mib = 1600$/s//&\nmemory_mib = 1500/' manifests/db.toml >"$work/cache.toml"
        export MEMORY=2G MANIFEST=$work/cache.toml
        rm -f "$work/built"
    elif [[ $MANIFEST != "$work/db.toml" ]]; then
        export MEMORY=$given MANIFEST=$work/db.toml
        rm -f "$work/built"
    fi
    fresh "$([[ $part != cut ]] || echo "$cut_disk")"
    "part_$part"
    stop
    echo "     часть $part: $((SECONDS - since)) с"
done
