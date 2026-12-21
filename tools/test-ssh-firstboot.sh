#!/usr/bin/env bash
# Общий образ без ключей SSH (kernel/src/firstboot.rs) в QEMU: один и тот же
# образ во всех загрузках, ключей в нём нет.
#   - служба метаданных сначала отвечает ошибкой: SSH выключен, ядро
#     спрашивает снова; затем ключи Hetzner — вход, ключ RSA не берётся;
#   - ключ хоста сделан машиной, отпечаток — в последовательной консоли;
#   - после перезагрузки служба с чужим ключом не спрашивается, ключи и ключ
#     хоста — с тома; отзыв ключа (key del) действует;
#   - новая метка rules_reset — ключи и ключ хоста заново;
#   - вторая машина с тем же образом: ключ EC2 (IMDSv2), другой ключ хоста;
#   - диск с ключами: служба не спрашивается; без тома — до перезагрузки.
# Служба метаданных — tools/fake-metadata.py за guestfwd: сеть гостя —
# 169.254.0.0/16, чтобы её адрес попал в неё.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
work=out/test-ssh-firstboot
rm -rf "$work"
mkdir -p "$work/secrets/audit"
for k in owner second evil ec2; do ssh-keygen -q -t ed25519 -N "" -C "$k@laptop" -f "$work/$k"; done
ssh-keygen -q -t rsa -b 2048 -N "" -C old@laptop -f "$work/rsa"
python3 -c 'import secrets; print(secrets.token_hex(32))' >"$work/secrets/audit/key"
truncate -s 160M "$work/data.img" "$work/data2.img"
# Ключи владельца из ~/.config в образ с ssh_keys не попадают.
unset WSOS_SSH_DIR
source tools/qemu-server.sh
ssh_port=$((HOST_PORT + 1))
export SECRETS=$work/secrets TIMEOUT=180
export NETDEV="user,id=n0,net=169.254.0.0/16,host=169.254.0.2,dns=169.254.0.3,dhcpstart=169.254.0.15,\
hostfwd=tcp:127.0.0.1:$HOST_PORT-169.254.0.15:8080,hostfwd=tcp:127.0.0.1:$ssh_port-169.254.0.15:22,\
guestfwd=tcp:169.254.169.254:80-cmd:python3 -I $PWD/tools/fake-metadata.py $PWD/$work"

fp() { ssh-keygen -lf "$1" | awk '{print $2}'; }
as() {
    local key=$1
    shift
    timeout 60 ssh -F /dev/null -p "$ssh_port" -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$work/known" \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none -i "$work/$key" wsos@127.0.0.1 "$@" </dev/null
}
wait_log() {
    for ((i = 0; i < $2; i++)); do
        grep -aq "$1" "$log" && return 0
        sleep 1
    done
    fail "нет строки «$1»: $(grep -a ' ssh: \| keys: ' "$log" | tail -5)"
}
# Отпечаток ключа хоста — из консоли, как его сверяет владелец; им же
# закрепляется ключ для входа.
trust_console() {
    wait_log "ssh: listening on port 22" "$1"
    host_fp=$(grep -ao "host key ed25519 SHA256:[^ ]*" "$log" | awk '{print $4}')
    timeout 60 ssh-keyscan -t ed25519 -p "$ssh_port" 127.0.0.1 2>/dev/null >"$work/known"
    [[ -n $host_fp && $(fp "$work/known") == "$host_fp" ]] || fail "ключ хоста не тот, что в консоли: $host_fp"
}
stop() {
    grep -q "EXCEPTION\|panicked" "$log" && fail "ошибка в логе ядра"
    kill $qemu
    wait $qemu 2>/dev/null || true
    cp "$log" "$work/boot$1.log"
}
asked() { [[ -s $work/requests ]]; }

# 1. Первая загрузка: служба не готова, затем отдаёт ключи.
echo unavailable >"$work/mode"
MANIFEST=manifests/ssh-firstboot.toml DATA_DISK=$work/data.img start_server ssh-firstboot
img=$PWD/out/test-ssh-firstboot.img
wait_log "ssh: no login keys yet: metadata service: .*status 503" 60
grep -aq "ssh: listening" "$log" && fail "SSH включён без ключей"
echo "ok   служба метаданных недоступна: SSH выключен, причина в логе"
printf '["%s", "%s"]' "$(cat "$work/owner.pub")" "$(cat "$work/rsa.pub")" >"$work/hetzner"
echo hetzner >"$work/mode"
trust_console 120
first_fp=$host_fp
out=$(as owner keys) || fail "вход ключом из метаданных: $out"
grep -q "^host key $first_fp  (made on this machine)$" <<<"$out" || fail "keys: $out"
grep -q "^$(fp "$work/owner.pub")  owner@laptop (metadata hetzner)  (this session)$" <<<"$out" || fail "keys: $out"
grep -aq "ssh: metadata hetzner: 1 keys not taken" "$log" || fail "нет записи о ключе RSA"
grep -aq "ssh: new host key: saved on the data volume" "$log" || fail "ключ хоста не записан на том"
as evil version >/dev/null 2>&1 && fail "вошёл чужой ключ"
echo "ok   ключи Hetzner взяты, ключ хоста сделан машиной и показан в консоли"
as owner key add "$(cat "$work/second.pub")" >/dev/null || fail "key add"
as second key del "$(fp "$work/owner.pub")" >/dev/null || fail "key del"
stop 1

# 2. Служба теперь отдаёт чужой ключ: её не спрашивают.
printf '["%s"]' "$(cat "$work/evil.pub")" >"$work/hetzner"
rm -f "$work/requests"
DATA_DISK=$work/data.img start_server ssh-firstboot "$img"
trust_console 60
[[ $host_fp == "$first_fp" ]] || fail "ключ хоста сменился: $host_fp"
as second version >/dev/null || fail "ключ с консоли не пережил перезагрузку"
as owner version >/dev/null 2>&1 && fail "отозванный ключ первой загрузки вошёл"
as evil version >/dev/null 2>&1 && fail "вошёл ключ, подставленный после первой загрузки"
asked && fail "служба метаданных спрошена снова: $(cat "$work/requests")"
echo "ok   после перезагрузки служба не спрашивается, ключ хоста прежний, отзыв действует"
stop 2

# 3. Новая метка сброса: первая загрузка заново.
{ echo 'rules_reset = "after-incident-1"'; cat manifests/ssh-firstboot.toml; } >"$work/reset.toml"
printf '["%s"]' "$(cat "$work/owner.pub")" >"$work/hetzner"
MANIFEST=$work/reset.toml DATA_DISK=$work/data.img start_server ssh-firstboot-reset
trust_console 60
[[ $host_fp != "$first_fp" ]] || fail "после сброса ключ хоста прежний"
as owner version >/dev/null || fail "после сброса ключ из метаданных не пускается"
as second version >/dev/null 2>&1 && fail "после сброса вошёл ключ с консоли"
echo "ok   новая метка rules_reset: ключи входа и ключ хоста — заново"
stop 3

# 4. Другая машина, тот же образ, другое облако.
echo ec2 >"$work/mode"
DATA_DISK=$work/data2.img start_server ssh-firstboot "$img"
trust_console 60
[[ $host_fp != "$first_fp" ]] || fail "у двух машин один ключ хоста"
out=$(as ec2 keys) || fail "вход ключом EC2: $out"
grep -q "ec2@laptop (metadata ec2)  (this session)$" <<<"$out" || fail "keys: $out"
echo "ok   вторая машина с тем же образом: ключ EC2 (IMDSv2), свой ключ хоста"
stop 4

# 5. Диск с ключами, тома нет.
{ echo '# wsos ssh keys'; cat "$work/second.pub"; } >"$work/keys.img"
truncate -s 1M "$work/keys.img"
rm -f "$work/requests"
DATA_DISK=$work/keys.img start_server ssh-firstboot "$img"
trust_console 60
as second version >/dev/null || fail "вход ключом с диска"
asked && fail "с диском ключей служба метаданных спрошена"
grep -aq "ssh: new host key: until reboot, no data volume" "$log" || fail "нет записи о ключе хоста без тома"
[[ $(head -c 15 "$work/keys.img") == "# wsos ssh keys" ]] || fail "диск с ключами изменён"
echo "ok   ключи с диска: вход без службы метаданных, диск не тронут"
stop 5
