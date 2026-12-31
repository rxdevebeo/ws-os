#!/usr/bin/env bash
# Файлы меняются посреди фиксации тома и ротации логов (userland/c/save-races.c)
# в QEMU; ядро с фичей save-race-test в этих местах ждёт или отказывает:
#   - фиксация отказала, когда том уже освободил номер удалённого файла: каталог
#     с этим номером сохраняет свои метки времени и права, и после обрыва питания;
#   - страницы, записанные после сбора имён, считаются в той же фиксации,
#     которая их пишет;
#   - копия хвоста лога, брошенная из-за переименования, не считается
#     несохранённым программы;
#   - без места: лог, который программа сама перенесла в ИМЯ.1, цел;
#   - на список изменённых файлов программ нет кучи: служебный файл ядра всё
#     равно записан, и после обрыва питания он на месте.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/qemu-server.sh
mkdir -p out
work=$(mktemp -d out/test-save-races.XXXXXX)
keys=$(mktemp -d)
qemu=
cleanup() {
    [[ -z $qemu ]] || { kill "$qemu" 2>/dev/null || true; wait "$qemu" 2>/dev/null || true; }
    rm -rf -- "$keys" "$work"
}
trap cleanup EXIT
mkdir -p "$work/root/bin"
for k in host_ed25519 client; do ssh-keygen -q -t ed25519 -N "" -C "wsos-test-$k" -f "$keys/$k"; done
cp "$keys/client.pub" "$keys/authorized_keys"
gcc -Wall -Wextra -Werror -static -O2 -pthread userland/c/save-races.c -o "$work/root/bin/save-races"
truncate -s 256M "$work/data.img"
cat >"$work/manifest.toml" <<'TOML'
volume = true

[program.race]
command = ["/bin/save-races"]
profile = "unrestricted"
restart = false
log_files = ["/data/log/*.log"]
log_files_mib = 1
data_mib = 3
TOML
export WSOS_SSH_DIR=$keys ROOTFS=$work/root MANIFEST=$work/manifest.toml DATA_DISK=$work/data.img \
    MEMORY=${MEMORY:-512M} TIMEOUT=${TIMEOUT:-300} FEATURES=save-race-test
console() {
    timeout 90 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
said() { tr -d '\r' <"$log" | sed -n 's/.*race\[[0-9]*\]: //p'; }
wait_said() { # СЛОВО СЕКУНД
    for ((i = 0; i < $2; i++)); do
        said | grep -q "^$1: " && return 0
        ! grep -aq 'panicked at' "$log" || fail "ядро упало"
        sleep 1
    done
    fail "программа молчит, последнее: $(said | tail -3)"
}
bad=0
wrong() {
    echo "FAIL save-races: $*" >&2
    bad=1
}
# Сколько страниц программы посчитали фиксации между двумя её строками.
counted() {
    tr -d '\r' <"$log" | sed -n "/race\[[0-9]*\]: $1\$/,/race\[[0-9]*\]: $2\$/s/.*a commit counts \([0-9]*\) pages.*/\1/p" | awk '{ sum += $1 } END { print sum + 0 }'
}

start_server save-races
trap cleanup EXIT
wait_said first 420
said | grep "^FAIL" >&2 && bad=1
log_has 'save-race-test: names are read' || wrong "паузы посреди сбора имён не было"
pages=$(counted 'late: write' 'late: saved')
[[ $pages == 32 ]] || wrong "страницы, записанные посреди сбора имён: в счёте «$pages» вместо 32"
pages=$(counted 'dropped: copy' 'dropped: saved')
[[ $pages == 1 ]] || wrong "с брошенной копией лога в счёте фиксаций «$pages» страниц вместо 1"
out=$(console env set race KEPT=yes) || wrong "env set: $out"
grep -q "saved on the data volume" <<<"$out" || wrong "без кучи под файлы программ служебный файл не записан: $out"
kill -9 "$qemu"
wait "$qemu" 2>/dev/null || true

start_server save-races out/test-save-races.img
trap cleanup EXIT
wait_said again 120
said | grep "^FAIL" >&2 && bad=1
console env | grep -q "^race  *KEPT .* yes$" || wrong "настройка не пережила обрыв питания: $(console env)"
log_lacks 'panicked at' || fail "ядро упало"
((bad == 0)) || exit 1
echo "ok   save-races: счёт страниц, метки каталога, лог и служебный файл целы"
