#!/usr/bin/env bash
# Имена меняются, пока том их собирает (volume::names, сбор порциями): питание
# пропадает в любой миг, и после загрузки каждый файл — ровно в одном месте.
#   DISKS=2 — на скольких томах, на каждом питание пропадает 3 раза (после
#   четырёх коротких загрузок ядро уходит в режим восстановления); FILES=3000 — файлов в каталоге,
#   который переносят целиком
# Ядро — рабочее: отладочное в эмуляции фиксирует такой поток имён по минуте.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/qemu-server.sh
mkdir -p out
work=$(mktemp -d out/test-volume-names.XXXXXX)
root=$work/root
mkdir -p "$root/bin"
gcc -Wall -Wextra -Werror -O2 -static -pthread userland/c/volume-names.c -o "$root/bin/volume-names"
cat >"$work/manifest.toml" <<E2
volume = true

[program.volume-names]
command = ["/bin/volume-names", "/data", "${FILES:-3000}"]
profile = "unrestricted"
restart = false
E2
export PROFILE=${PROFILE:-release} ROOTFS=$root MANIFEST=$work/manifest.toml DATA_DISK=$work/data.img SMP=${SMP:-4} MEMORY=${MEMORY:-1G}
said() { tr -d '\r' <"$log" | sed -n 's/.*volume-names\[[0-9]*\]: //p'; }
image=
cuts=0
for ((round = 0; round < 4 * ${DISKS:-2}; round++)); do
    ((round % 4)) || { rm -f "$work/data.img"; truncate -s 512M "$work/data.img"; }
    start_server volume-names "$image"
    image=out/test-volume-names.img
    # Питание пропадает на разных фиксациях и в разных местах каждой.
    commits=$((2 + round % 3))
    for ((i = 0; i < 600; i++)); do
        ! said | grep "^bad: " || fail "загрузка $round: файлы не на месте"
        log_lacks_now 'panicked at\|volume-names\[[0-9]*\]: exited' || fail "загрузка $round: программа или ядро упали"
        (($(said | grep -c "^commit ") < commits)) || break
        sleep 0.2
    done
    ((i < 600)) || fail "загрузка $round: фиксаций меньше $commits"
    if ((round % 4)); then
        said | grep "^whole: " || fail "загрузка $round: проверки не было"
        cuts=$((cuts + 1))
    fi
    sleep "0.$((RANDOM % 9 + 1))"
    kill -9 "$qemu"
    wait "$qemu" 2>/dev/null || true
done
rm -rf -- "$work"
echo "ok   volume-names: $cuts отключений питания, каждый файл — в одном месте"
