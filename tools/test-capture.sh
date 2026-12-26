#!/usr/bin/env bash
# Захват кадров `capture` в QEMU (kernel/src/net/capture.rs):
#   - файл читает tcpdump: обе стороны соединения, содержимое, верные
#     контрольные суммы и там, где их досчитывает устройство;
#   - N, --for, --snap и фильтр; SYN, который отбросил белый список, виден;
#   - своего сеанса SSH в файле нет;
#   - второй захват — отказ; оборванный клиентом освобождает место;
#   - медленный читатель теряет кадры, но файл остаётся целым, а сеть живой;
#   - ключу выкатки и в оболочке — отказ; начало и конец — в логе и журнале.
# Сеть — TAP с заголовком virtio-net в своём пространстве имён, как в
# tools/test-net-csum.sh: в пользовательской сети QEMU разгрузки нет.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/log.sh
work=$PWD/out/test-capture
keys=$work/ssh
log=$work/serial.log
export FIRMWARE=${FIRMWARE:-bios}
if [[ ${1:-} != inside ]]; then
    unshare -Urn true 2>/dev/null || { echo "skip capture: нет пространств имён пользователя"; exit 0; }
    [[ -w /dev/net/tun ]] || { echo "skip capture: нет /dev/net/tun"; exit 0; }
    command -v tcpdump >/dev/null || { echo "skip capture: нет tcpdump"; exit 0; }
    source tools/env.sh
    rm -rf "$work"
    mkdir -p "$keys" "$work/root/bin" "$work/secrets/audit"
    for k in host_ed25519 client ci; do ssh-keygen -q -t ed25519 -N "" -C "wsos-test-$k" -f "$keys/$k"; done
    cp "$keys/client.pub" "$keys/authorized_keys"
    python3 -c 'import secrets; print(secrets.token_hex(32))' >"$work/secrets/audit/key"
    gcc -Wall -Wextra -Werror -static -O2 userland/c/log-fixture.c -o "$work/root/bin/log-fixture"
    WSOS_TEST_ROUTES=1 WSOS_TRUST_GATEWAY=1 WSOS_SSH_DIR="$keys" OUT="$work/wsos.img" ROOTFS="$work/root" MANIFEST=manifests/capture.toml \
        SECRETS="$work/secrets" tools/build.sh >"$work/build.log" 2>&1 || { tail -30 "$work/build.log" >&2; exit 1; }
    exec unshare -Urn "$0" inside
fi

vm=
cleanup() {
    kill -9 $vm 2>/dev/null || true
    wait $vm 2>/dev/null || true
    rm -rf "$keys" "$work/secrets"
}
trap cleanup EXIT
fail() {
    echo "FAIL capture: $*, лог: $log" >&2
    exit 1
}
ip link set lo up
ip tuntap add dev wsos0 mode tap vnet_hdr
ip addr add 10.0.2.2/24 dev wsos0
ip link set wsos0 up
guest=10.0.2.15
MACHINE=q35 MEMORY=256M IMG="$work/wsos.img" DISK= RELEASE_DISK= DATA_DISK= \
    NETDEV=tap,id=n0,ifname=wsos0,script=no,downscript=no,vnet_hdr=on \
    tools/qemu.sh </dev/null >"$log" 2>&1 &
vm=$!
for ((i = 0; i < 600; i++)); do
    grep -aq 'log app listening' "$log" && break
    kill -0 "$vm" 2>/dev/null || fail "QEMU завершился"
    sleep .2
done
((i < 600)) || fail "программа не запустилась"
log_has "transmit offload: checksums true" || fail "устройство не считает суммы: $(grep -a offload "$log")"
key=client
console() {
    timeout 240 ssh -F /dev/null -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/$key" "wsos@$guest" "$@"
}
begun=0 # захватов начато
# opened ФАЙЛ — ждёт заголовка pcap: ядро шлёт его клиенту сразу. По строке в
# логе судить нельзя: последовательный порт отстаёт от событий на десятки
# секунд, и к её приходу короткий захват уже кончился бы.
opened() {
    local i
    for ((i = 0; i < 900; i++)); do
        [[ $(head -c 4 "$1" | od -An -tx1 | tr -d ' ') == d4c3b2a1 ]] && { begun=$((begun + 1)); return 0; }
        sleep .1
    done
    return 1
}
# all_stopped — ждёт целых строк о конце всех начатых захватов.
all_stopped() {
    local i
    for ((i = 0; i < 450; i++)); do
        (($(grep -ac $'capture: stopped: [0-9]* frames, [0-9]* dropped\r' "$log") == begun)) && return 0
        sleep .2
    done
    return 1
}
# begin ФАЙЛ АРГУМЕНТЫ — захват в фоне; возврат, когда он начался.
begin() {
    local file=$1
    shift
    : >"$file"
    console "capture $*" </dev/null >"$file" &
    cap=$!
    opened "$file" || fail "capture $* не начался: $(head -c 300 "$file")"
}
# -Z root: сменить пользователя в своём пространстве имён tcpdump не может.
dump() { tcpdump -Z root -nn -r "$@" 2>"$work/tcpdump.err" || fail "tcpdump: $(cat "$work/tcpdump.err")"; }
frames() { dump "$@" | wc -l; }
say() { curl -sf --max-time 20 -o /dev/null "http://$guest:3000/out" -d "$1"; }

begin "$work/a.pcap" --for 8s tcp port 3000
say "capture-needle" || fail "/out"
curl -sf --max-time 20 -o /dev/null "http://$guest:8080/metrics" || fail "/metrics"
wait "$cap" || fail "capture --for: код $?"
(($(frames "$work/a.pcap" "src port 3000") >= 3 && $(frames "$work/a.pcap" "dst port 3000") >= 3)) ||
    fail "не обе стороны: $(dump "$work/a.pcap")"
[[ $(frames "$work/a.pcap" not port 3000) == 0 ]] || fail "фильтр пропустил чужое"
grep -q capture-needle <<<"$(dump "$work/a.pcap" -A)" || fail "нет содержимого запроса"
sums=$(dump "$work/a.pcap" -vv "src port 3000")
grep -q "cksum 0x[0-9a-f]* (correct)" <<<"$sums" && ! grep -q incorrect <<<"$sums" || fail "суммы: $sums"
echo "ok   --for, фильтр, обе стороны, суммы верны: $(frames "$work/a.pcap") кадров"

# Поток читается, пока захват идёт: так его показывает Wireshark (-k -i -).
(console "capture --for 20s tcp port 3000" </dev/null | tcpdump -Z root -nn -l -r - >"$work/live.txt" 2>"$work/tcpdump.err") &
live=$!
for ((i = 0; i < 100; i++)); do
    say "live" || fail "/out"
    grep -q '\.3000' "$work/live.txt" && break
    sleep .1
done
kill -0 "$live" 2>/dev/null && ((i < 100)) || fail "кадров нет, пока захват идёт: $(cat "$work/tcpdump.err")"
wait "$live" || fail "захват в tcpdump: $(cat "$work/tcpdump.err")"
begun=$((begun + 1))
echo "ok   кадры видны, пока захват идёт"

begin "$work/b.pcap" 4 --for 60s --snap 60 tcp dst port 3000
say "snap-needle" && say "snap-needle" || fail "/out"
wait "$cap" || fail "capture N: код $?"
[[ $(frames "$work/b.pcap") == 4 ]] || fail "кадров не 4: $(dump "$work/b.pcap")"
grep -aq snap-needle "$work/b.pcap" && fail "--snap не обрезал кадр"
echo "ok   N и --snap"

# Без фильтра: своих кадров SSH нет, хотя сеансы идут.
begin "$work/c.pcap" --for 15s
console uptime </dev/null >/dev/null
curl -sf --max-time 20 -o /dev/null "http://$guest:8080/metrics"
out=$(console "capture 1" </dev/null) && fail "второй захват принят"
[[ $out == "another capture is running" ]] || fail "второй захват: $out"
wait "$cap" || fail "capture без фильтра: код $?"
[[ $(frames "$work/c.pcap" port 22) == 0 && $(frames "$work/c.pcap" port 8080) -gt 5 ]] ||
    fail "свой SSH в файле: $(dump "$work/c.pcap" | head)"
echo "ok   своего SSH нет, второй захват — отказ"

# Белый список: соединение молчит, а SYN виден.
console "allow app add 192.0.2.1" </dev/null >/dev/null || fail "allow"
begin "$work/d.pcap" --for 10s port 3000
curl -s --max-time 3 -o /dev/null "http://$guest:3000/" && fail "белый список не действует"
wait "$cap" || fail "capture: код $?"
(($(frames "$work/d.pcap" "dst port 3000") >= 1)) && [[ $(frames "$work/d.pcap" "src port 3000") == 0 ]] ||
    fail "отброшенный SYN: $(dump "$work/d.pcap")"
console "rules reset" </dev/null >/dev/null || fail "rules reset"
echo "ok   отброшенный белым списком SYN виден"

# Клиент ушёл.
begin "$work/e.pcap" --for 1h udp port 9
pkill -P "$cap" # timeout, а он — ssh
wait "$cap" 2>/dev/null || true
all_stopped || fail "захват ушедшего клиента не остановлен"
echo "ok   клиент ушёл — захват остановлен"

# Медленный читатель.
: >"$work/f.pcap"
(console "capture 1000000 --for 25s tcp port 8080" </dev/null | (head -c 24; sleep 20; cat) >"$work/f.pcap") &
cap=$!
opened "$work/f.pcap" || fail "захват для медленного читателя не начался: $(head -c 300 "$work/f.pcap")"
for ((i = 0; i < 4; i++)); do
    python3 -I - "$guest" <<'PY' || fail "сеть при медленном читателе"
import sys, urllib.request
for _ in range(2):
    body = urllib.request.urlopen(f"http://{sys.argv[1]}:8080/test/stream/2000000", timeout=30).read()
    assert len(body) == 2000000
PY
done
wait "$cap" || fail "медленный читатель: код $?"
all_stopped || fail "в логе нет конца захвата для медленного читателя: $(tail -c 300 "$log")"
last=$(log_last 'capture: stopped: [0-9]* frames, [0-9]* dropped')
[[ $last =~ ([0-9]+)\ frames,\ ([0-9]+)\ dropped ]] || fail "строка о конце захвата: $last"
((BASH_REMATCH[2] > 0)) || fail "потерь нет, проверка не нагрузила буфер: $last"
[[ $(frames "$work/f.pcap") == "${BASH_REMATCH[1]}" ]] || fail "в файле $(frames "$work/f.pcap") кадров, в логе: $last"
echo "ok   медленный читатель: ${BASH_REMATCH[1]} кадров, потеряно ${BASH_REMATCH[2]}, файл цел"

# Права и ошибки.
console "key add role=deploy expires=never $(cat "$keys/ci.pub")" </dev/null >/dev/null || fail "key add"
key=ci
out=$(console "capture 1" </dev/null) && fail "ключ выкатки: capture принят"
grep -q "role=deploy" <<<"$out" || fail "ключ выкатки: $out"
key=client
out=$(printf 'capture 1\nexit\n' | console)
grep -q "usage: ssh HOST capture" <<<"$out" || fail "оболочка: $out"
out=$(console "capture tcp or udp" </dev/null) && fail "or принят"
grep -q "usage:" <<<"$out" || fail "or: $out"
for line in "ssh-command session=[0-9]* SHA256:[^ ]* capture --for 8s tcp port 3000" "capture-end [0-9]* frames" \
    "ssh-denied session=[0-9]* SHA256:[^ ]* capture 1"; do
    log_has " audit: .*$line" || fail "в журнале нет «$line»: $(grep -a ' audit: ' "$log" | tail -5)"
done
python3 -I tools/audit-verify.py "@$work/secrets/audit/key" "$log" >"$work/verify" || fail "журнал: $(cat "$work/verify")"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
echo "ok   capture: ключ выкатки и оболочка — отказ, записи в журнале"
