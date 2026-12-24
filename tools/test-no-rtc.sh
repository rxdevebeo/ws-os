#!/usr/bin/env bash
# Машина без часов CMOS (kernel/src/clock.rs, boot.rs) в QEMU: ядро с фичей
# no-rtc-test, где «последний час» аварийных загрузок — две минуты. Каждая
# загрузка начинается с одного и того же времени:
#   - редкие сбои питания (между ними больше часа работы) не складываются в
#     режим восстановления;
#   - частые — складываются;
#   - ключ со сроком без серверов времени не пускается, после сверки —
#     пускается, часы переводит на настоящее время первая сверка.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip no-rtc: нет $BUN"; exit 0; }
source tools/env.sh
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
source tools/qemu-server.sh
work=out/test-no-rtc
rm -rf "$work"
keys=$work/ssh
mkdir -p "$keys"
for k in host_ed25519 client ci; do ssh-keygen -q -t ed25519 -N "" -C "$k" -f "$keys/$k"; done
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
truncate -s 160M "$work/data.img"
ntp=$((HOST_PORT + 50))
cat >"$work/m.toml" <<TOML
volume = true
ntp = ["10.0.2.2:$ntp", "10.0.2.2:$((ntp + 1))"]

[program.app]
command = ["/bin/bun", "/app/load.js"]
profile = "bun"
port = 3000
TOML
mocks=()
qemu=
cleanup() { kill $qemu "${mocks[@]}" 2>/dev/null || true; rm -rf "$keys"; }
trap cleanup EXIT
say() { for i in 0 1; do echo "$1" >"$work/ntp$i.new"; mv "$work/ntp$i.new" "$work/ntp$i"; done; }
say off
for i in 0 1; do
    python3 -I tools/ntp-mock.py $((ntp + i)) "$work/ntp$i" "$work/reference" >"$work/ntp$i.log" 2>&1 &
    mocks+=($!)
done
export ROOTFS=$rootfs MANIFEST=$work/m.toml MEMORY=2G CPU=max TIMEOUT=600 APP_PORT=3000 DATA_DISK=$work/data.img
as() {
    local key=$1
    shift
    timeout 100 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/$key" wsos@127.0.0.1 "$@" </dev/null
}
n=0
boot() { # прежняя машина обрывается, как при сбое питания
    if [[ -n $qemu ]]; then
        kill -9 "$qemu"
        wait "$qemu" 2>/dev/null || true
        cp "$log" "$log.boot$n"
    fi
    n=$((n + 1))
    start_server no-rtc out/test-no-rtc.img
    trap cleanup EXIT
}
confirm() { # иначе неподтверждённые загрузки подряд — режим восстановления сам по себе
    for ((i = 0; i < 180; i++)); do
        curl --silent --fail --max-time 5 "http://127.0.0.1:$((HOST_PORT + 2))/" >/dev/null && break
        sleep 1
    done
    ((i < 180)) || fail "загрузка $n: программа не отвечает: $(grep -a 'recovery' "$log" | tail -1)"
    as client boot confirm >/dev/null || fail "boot confirm"
}

WSOS_TEST_ROUTES=1 WSOS_TRUST_GATEWAY=1 FEATURES=no-rtc-test OUT=out/test-no-rtc.img tools/build.sh >"$work/build.log" 2>&1 ||
    { tail -20 "$work/build.log"; exit 1; }
for _ in 1 2 3 4 5; do
    boot
    log_has "this machine has no CMOS clock" || fail "часы CMOS нашлись"
    confirm
    # Метрика — сбоев «за последний час»: через две минуты работы их нет.
    for ((i = 0; i < 300; i++)); do
        [[ $(metric boot_crashes_hour) == 0 ]] && break
        sleep 1
    done
    ((i < 300)) || fail "загрузка $n: прежние сбои не забыты"
    log_settled
done
echo "ok   четыре сбоя питания с перерывами: режима восстановления нет"

sync() { # серверы отвечают; без RTC первая сверка ждёт согласия второго сервера
    local out= shown off=0
    say 0
    for ((i = 0; i < 400; i++)); do
        if out=$(as client time) && grep -q "^synced with" <<<"$out"; then
            shown=$(date -u -d "$(head -1 <<<"$out")" +%s)
            off=$(($(date +%s) - shown))
            ((off >= -5 && off <= 5)) && return
        fi
        sleep 1
    done
    fail "часы не сверены, отстают на $off с: $out"
}
sync
as client key add "can=status expires=90d $(cat "$keys/ci.pub")" >/dev/null || fail "key add"
as ci status >/dev/null || fail "ключ со сроком не пущен"
say off
boot
confirm
as ci status >/dev/null 2>&1 && fail "ключ со сроком пущен, а часы не выставлены"
sync
as ci status >/dev/null || fail "ключ со сроком не пущен после сверки"
echo "ok   первая сверка переводит часы на настоящее время; ключ со сроком пущен только после неё"

say off
for _ in 1 2 3; do
    boot
    confirm_now=$(grep -ac 'recovery mode' "$log" || true)
    ((confirm_now == 0)) || break
    confirm
done
log_has "recovery mode: .*crash" || fail "частые сбои не включили режим восстановления"
echo "ok   частые сбои без часов: режим восстановления"
echo "ok   no-rtc"
