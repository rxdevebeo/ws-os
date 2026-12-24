#!/usr/bin/env bash
# Проверка tools/vps-deploy.sh в QEMU (KVM, если /dev/kvm доступен на запись,
# иначе или с WSOS_QEMU_ACCEL=tcg — TCG, в несколько раз дольше): облачный Debian 13 загружается
# как VPS (virtio-net, virtio-blk, DHCP, вход по ключу пользователем debian
# с sudo), vps-deploy.sh пишет WS-OS на его же загрузочный диск поверх
# работающей системы, машина перезагружается в WS-OS и отвечает на /healthz.
#
# Образ Debian (около 400 МиБ) скачивается один раз в ~/.cache/wsos и
# сверяется по SHA512SUMS с cloud.debian.org; каждый прогон работает с копией.
# Ключ пользователя cloud-init получает по SMBIOS (ds=nocloud) с HTTP-сервера
# на хосте — без seed-ISO.
#
#   FIRMWARE=bios (по умолчанию) или uefi (нужен OVMF, см. tools/qemu.sh)
#   STATIC=1  перед записью адрес Debian делается статическим (без DHCP):
#             vps-deploy переносит его в секрет net/ipv4, WS-OS берёт его оттуда
#   HOST_PORT — первый из трёх портов на 127.0.0.1 (по умолчанию 18480):
#               SSH гостя, HTTP WS-OS (8080), HTTP-сервер cloud-init
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/log.sh

firmware=${FIRMWARE:-bios}
base=${HOST_PORT:-18480}
ssh_port=$base http_port=$((base + 1)) seed_port=$((base + 2))
accel=(-accel tcg -cpu max) slow=4
[[ ${WSOS_QEMU_ACCEL:-auto} != tcg && -w /dev/kvm ]] && accel=(-accel kvm -cpu host) slow=1

cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
name=debian-13-genericcloud-amd64.qcow2
url=https://cloud.debian.org/images/cloud/trixie/latest
mkdir -p "$cache"
if [[ ! -f $cache/$name ]]; then
    echo "скачивание $url/$name..."
    curl --fail --silent --show-error -L -o "$cache/$name.part" "$url/$name"
    curl --fail --silent --show-error -L -o "$cache/$name.SHA512SUMS" "$url/SHA512SUMS"
    want=$(awk -v n="$name" '$2 == n { print $1 }' "$cache/$name.SHA512SUMS")
    got=$(sha512sum "$cache/$name.part" | cut -d' ' -f1)
    [[ -n $want && $want == "$got" ]] || { rm -f "$cache/$name.part"; echo "FAIL vps-deploy: SHA-512 образа Debian не совпал"; exit 1; }
    mv "$cache/$name.part" "$cache/$name"
fi

work=out/vps-deploy
log=$work/serial.log
rm -rf "$work"; mkdir -p "$work/seed" "$work/ssh" "$work/secrets"
fail() { echo "FAIL vps-deploy: $*, лог: $log"; exit 1; }
# Ключ — на файловой системе Linux: на /mnt/* (WSL) права 0777, ssh его отвергает.
keydir=$(mktemp -d)
cp "$cache/$name" "$work/disk.qcow2"
ssh-keygen -q -t ed25519 -N '' -C wsos-vps-test -f "$keydir/key"
cat >"$work/seed/user-data" <<EOF
#cloud-config
ssh_authorized_keys:
  - $(cat "$keydir/key.pub")
ssh_pwauth: false
# Все подключения стенда идут с одного адреса (10.0.2.2), и попытки до
# установки ключа включили бы штраф OpenSSH 9.8+ (PerSourcePenalties) на
# минуты. bootcmd выполняется до запуска sshd.
bootcmd:
  - echo 'PerSourcePenalties no' >/etc/ssh/sshd_config.d/10-wsos-test.conf
EOF
printf 'instance-id: wsos-vps-test\nlocal-hostname: wsos-vps-test\n' >"$work/seed/meta-data"
: >"$work/seed/vendor-data"

python3 -I -m http.server --bind 127.0.0.1 --directory "$work/seed" "$seed_port" >"$work/seed.log" 2>&1 &
seed=$!
firmware_args=()
[[ $firmware == uefi ]] && firmware_args=(-bios "${OVMF:-/usr/share/ovmf/OVMF.fd}")
qemu-system-x86_64 "${accel[@]}" -m 2048 -smp 2 "${firmware_args[@]}" \
    -drive file="$work/disk.qcow2",if=virtio,format=qcow2 \
    -netdev user,id=n0,hostfwd=tcp:127.0.0.1:$ssh_port-:22,hostfwd=tcp:127.0.0.1:$http_port-:8080 \
    -device virtio-net-pci,netdev=n0 \
    -smbios "type=1,serial=ds=nocloud;s=http://10.0.2.2:$seed_port/" \
    -display none -serial file:"$log" &
qemu=$!
trap 'kill $qemu $seed 2>/dev/null || true; wait $qemu $seed 2>/dev/null || true; rm -rf "$keydir"' EXIT

ssh_test=(-p "$ssh_port" -i "$keydir/key" -o IdentitiesOnly=yes -o StrictHostKeyChecking=no
    -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 -o BatchMode=yes)
for ((i = 0; i < 90 * slow; i++)); do
    ssh "${ssh_test[@]}" debian@127.0.0.1 'cloud-init status --wait >/dev/null 2>&1; true' 2>/dev/null && break
    kill -0 $qemu 2>/dev/null || fail "QEMU завершился"
    sleep 2
done
((i < 90 * slow)) || fail "Debian не пустил по SSH за $((3 * slow)) мин"
echo "ok   Debian загрузился, вход по ключу"
if [[ ${STATIC:-} == 1 ]]; then
    # Как у площадки без DHCP: адрес с бессрочным временем жизни ip не
    # помечает как dynamic, probe видит address=static.
    ssh "${ssh_test[@]}" debian@127.0.0.1 'sudo sh -s' <<'NET'
dev=$(ip -4 route show default | awk '{ print $5; exit }')
ip addr change 10.0.2.15/24 dev "$dev" valid_lft forever preferred_lft forever
NET
fi

# Секреты владельца и ключ хоста — пустые каталоги: в тестовый образ не
# попадает ничего из ~/.config/wsos.
# Готовность и /healthz — на 8080: в рабочем образе этого сервера нет.
fingerprint=$(ssh "${ssh_test[@]}" debian@127.0.0.1 'ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub' | cut -d' ' -f2)
[[ $fingerprint == SHA256:* ]] || fail "отпечаток ключа хоста: $fingerprint"
# Без отпечатка и с чужим — отказ до первого входа: в журнале сервера ничего.
refused() { # refused ЧТО ТЕКСТ ОТПЕЧАТОК
    local out before after
    before=$(ssh "${ssh_test[@]}" debian@127.0.0.1 'sudo journalctl -b | grep -c "sshd.*Accepted"')
    out=$(HOST_FINGERPRINT=$3 YES=127.0.0.1 SSH_PORT=$ssh_port SSH_USER=debian SSH_KEY=$keydir/key VPS_KNOWN_HOSTS=$work/known_hosts \
        tools/vps-deploy.sh deploy 127.0.0.1 2>&1) && fail "$1: запись началась"
    [[ $out == *"$2"* ]] || fail "$1: $out"
    after=$(ssh "${ssh_test[@]}" debian@127.0.0.1 'sudo journalctl -b | grep -c "sshd.*Accepted"')
    ((10#${after//[!0-9]/} == 10#${before//[!0-9]/} + 1)) || fail "$1: vps-deploy вошёл на сервер"
    [[ ! -s $work/known_hosts ]] || fail "$1: ключ хоста закреплён"
}
refused "без отпечатка" "укажите HOST_FINGERPRINT" ""
refused "чужой отпечаток" "отказ" "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
echo "ok   без отпечатка ключа хоста и с чужим — отказ до входа"

HOST_FINGERPRINT=$fingerprint YES=127.0.0.1 WSOS_BUILTIN_HTTP=1 SSH_PORT=$ssh_port SSH_USER=debian SSH_KEY=$keydir/key VPS_KNOWN_HOSTS=$work/known_hosts \
    WSOS_SSH_DIR=$work/ssh WSOS_SECRETS_DIR=$work/secrets \
    tools/vps-deploy.sh deploy 127.0.0.1 "" "$firmware" | sed 's/^/     /'

for ((i = 0; i < 120 * slow; i++)); do
    grep -aq "http: listening" "$log" && break
    kill -0 $qemu 2>/dev/null || fail "QEMU завершился"
    sleep 1
done
((i < 120 * slow)) || fail "WS-OS не загрузилась за $((2 * slow)) мин после записи"
log_has "wsos-deploy: image written and verified" || fail "нет строки о сверке записанного образа"
if [[ ${STATIC:-} == 1 ]]; then
    log_has "net: address from secret net/ipv4" || fail "WS-OS не взяла адрес из секрета net/ipv4"
    log_has "net: manifest: ip 10.0.2.15/24, gateway 10.0.2.2" || fail "адрес из секрета не тот: $(grep -a 'net:' "$log" | tail -3)"
    grep -aq "net: dhcp" "$log" && fail "WS-OS спрашивала DHCP"
fi
curl --silent --fail --max-time 10 "http://127.0.0.1:$http_port/healthz" >/dev/null || fail "/healthz WS-OS"
echo "ok   образ записан поверх работающего Debian и сверен, WS-OS загрузилась ($firmware${STATIC:+, адрес из net/ipv4}) и отвечает"
