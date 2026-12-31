#!/usr/bin/env bash
# Записать WS-OS на VPS поверх работающего Linux — без импорта образа, ISO и
# rescue-системы: подходит любой площадке, где можно поставить обычный Linux
# с SSH (Vultr, DigitalOcean, Linode, UpCloud, Contabo и др.).
#
#   tools/vps-deploy.sh probe  HOST                прошивка, загрузочный диск, сеть, DHCP
#   tools/vps-deploy.sh deploy HOST [DISK] [bios|uefi]
#                                                  собрать образ и записать его на DISK
#                                                  (по умолчанию — диск корня системы,
#                                                  прошивка — как у работающей системы)
#   tools/vps-deploy.sh check  HOST                после загрузки WS-OS (tools/hetzner.sh check)
#
# Как пишется диск, с которого работает система. Образ копируется в tmpfs
# (/dev/shm) и сверяется по SHA-256. Туда же копируются sh, dd, cmp и их
# библиотеки, запись идёт из chroot в tmpfs: программа записи не читает ничего
# с диска, который перезаписывает. Перед записью все процессы, кроме init,
# останавливаются (SIGSTOP) и файловые системы перемонтируются только для
# чтения (sysrq u): ни журнал ext4, ни работающие службы не пишут поверх
# образа. После записи — сверка с диском и перезагрузка (sysrq b). Если ядро
# Linux всё же упадёт, kernel.panic=10 перезагрузит машину.
#
# Сеть WS-OS: DHCP, как у большинства VPS. Если адрес системы не из DHCP
# (probe пишет address=static), deploy переносит её адрес, шлюз и DNS в секрет
# образа net/ipv4 с dhcp = false (kernel/src/secrets.rs): ядро возьмёт их
# вместо DHCP. NET_IPV4=файл — свой секрет net/ipv4 вместо этого. FORCE=1 —
# пропустить проверки сети и драйвера.
#
# Переменные:
#   SSH_USER=root     пользователь; не root — команды через sudo без пароля
#                     (у облачных образов это пользователь по умолчанию)
#   SSH_KEY=путь      ключ SSH; SSH_PORT — порт (по умолчанию 22)
#   HOST_FINGERPRINT=SHA256:…  отпечаток ключа хоста (на сервере:
#                     ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub, из
#                     консоли провайдера). deploy без него отказывается: в
#                     образе — секреты. HOST_TOFU=1 — принять ключ без сверки.
#                     Ключ закрепляется в VPS_KNOWN_HOSTS (по умолчанию
#                     ~/.cache/wsos/vps_known_hosts)
#   YES=HOST          подтверждение без вопроса (для скриптов и тестов)
#   остальные — как у tools/hetzner.sh deploy (BUN, APP, MANIFEST, WSOS_TLS_*,
#                     WSOS_SSH_DIR, WSOS_SECRETS_DIR; tools/deploy-image.sh)
#
# Проверка в QEMU — tools/test-vps-deploy.sh.
set -euo pipefail
cd "$(dirname "$0")/.."

cmd=${1:-}
host=${2:-}
[[ -n $cmd && -n $host ]] || { sed -n '1d;/^#/!q;p' "$0"; exit 2; }
[[ $host =~ ^[A-Za-z0-9.:-]+$ ]] || { echo "адрес: имя или IP" >&2; exit 2; }

user=${SSH_USER:-root}
[[ $user =~ ^[a-z_][a-z0-9_-]*$ ]] || { echo "SSH_USER: имя пользователя" >&2; exit 2; }
ssh_port=${SSH_PORT:-22}
[[ $ssh_port =~ ^[0-9]+$ ]] || { echo "SSH_PORT: число" >&2; exit 2; }
known=${VPS_KNOWN_HOSTS:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/vps_known_hosts}
mkdir -p "$(dirname "$known")"
ssh_opts=(-p "$ssh_port" -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$known" -o HashKnownHosts=no
    -o HostKeyAlgorithms=ssh-ed25519 -o LogLevel=ERROR -o ConnectTimeout=10)
[[ -n ${SSH_KEY:-} ]] && ssh_opts+=(-i "$SSH_KEY" -o IdentitiesOnly=yes)
known_name=$host
((ssh_port == 22)) || known_name="[$host]:$ssh_port"
sudo=
[[ $user == root ]] || sudo="sudo -n"

remote() { ssh "${ssh_opts[@]}" "$user@$host" "$@"; }

# Ключ хоста закрепляется и сверяется с HOST_FINGERPRINT до первого входа;
# дальше ssh проверяет его строго.
pin() {
    local got scan
    [[ -z ${HOST_FINGERPRINT:-} || $HOST_FINGERPRINT == SHA256:* ]] || { echo "HOST_FINGERPRINT: SHA256:…" >&2; exit 2; }
    [[ $cmd != deploy || -n ${HOST_FINGERPRINT:-} || ${HOST_TOFU:-} == 1 ]] || {
        echo "укажите HOST_FINGERPRINT=SHA256:… (в консоли сервера: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub): в образе секреты; HOST_TOFU=1 — принять ключ без сверки" >&2
        exit 2
    }
    if ! ssh-keygen -F "$known_name" -f "$known" >/dev/null 2>&1; then
        scan=$(ssh-keyscan -T 20 -p "$ssh_port" -t ed25519 "$host" 2>/dev/null) || true
        [[ -n $scan ]] || { echo "$host не отвечает по SSH" >&2; exit 1; }
        got=$(ssh-keygen -lf - <<<"$scan" 2>/dev/null | awk '{ print $2; exit }')
        [[ -z ${HOST_FINGERPRINT:-} || $got == "$HOST_FINGERPRINT" ]] ||
            { echo "ключ хоста $known_name: $got, ожидался $HOST_FINGERPRINT — отказ" >&2; exit 1; }
        [[ -n ${HOST_FINGERPRINT:-} ]] || echo "ключ хоста $known_name принят без сверки: $got" >&2
        printf '%s\n' "$scan" >>"$known"
    elif [[ -n ${HOST_FINGERPRINT:-} ]]; then
        got=$(ssh-keygen -l -F "$known_name" -f "$known" 2>/dev/null | awk '/ED25519/ { print $3; exit }')
        [[ $got == "$HOST_FINGERPRINT" ]] || {
            echo "ключ хоста $known_name: закреплён $got, ожидался $HOST_FINGERPRINT — отказ (забыть прежний: ssh-keygen -R '$known_name' -f '$known')" >&2
            exit 1
        }
    fi
    remote true || { echo "$host не отвечает по SSH (или сменил ключ хоста — см. выше)" >&2; exit 1; }
}

# Проба: строки «ключ=значение» для deploy и понятный человеку отчёт.
probe_script='
set -eu
fw=bios; [ -d /sys/firmware/efi ] && fw=uefi
echo "firmware=$fw"
src=$(findmnt -no SOURCE /); src=${src%%[*}
disks=$(lsblk -rnso NAME,TYPE "$src" | awk "\$2 == \"disk\" { print \$1 }" | sort -u)
if [ "$(echo "$disks" | wc -l)" = 1 ] && [ -n "$disks" ]; then
    echo "disk=/dev/$disks"
    echo "disk_bytes=$(cat /sys/block/$disks/size)"
fi
echo "root=$src"
echo "shm_kib=$(df -k --output=avail /dev/shm | tail -n 1 | tr -d " ")"
echo "mem_kib=$(awk "/^MemAvailable:/ { print \$2 }" /proc/meminfo)"
for d in /sys/class/net/*/device/driver; do
    [ -e "$d" ] && echo "net_driver=$(basename "$(readlink -f "$d")")"
done
if ip -4 -o addr show scope global | grep -q dynamic; then echo "address=dhcp"; else echo "address=static"; fi
addrs=$(ip -4 -o addr show scope global | awk "{ print \$4 }")
[ "$(echo "$addrs" | wc -l)" = 1 ] && [ -n "$addrs" ] && echo "ipv4=$addrs"
echo "gateway=$(ip -4 route show default | awk "{ print \$3; exit }")"
for f in /run/systemd/resolve/resolv.conf /etc/resolv.conf; do
    [ -f "$f" ] || continue
    dns=$(awk "\$1 == \"nameserver\" && \$2 ~ /^[0-9.]+\$/ && \$2 !~ /^127\./ { print \$2 }" "$f" | head -n 4 | tr "\n" " ")
    [ -n "$dns" ] && { echo "dns=$dns"; break; }
done
ip -4 -o addr show scope global | awk "{ print \"addr=\" \$2 \" \" \$4 }"
ip -4 route show default | sed "s/^/route=/"
'

probe() {
    pin
    remote "sh -s" <<<"$probe_script"
}

value() { awk -F= -v k="$1" '$1 == k { sub(/^[^=]*=/, ""); print; exit }' <<<"$2"; }

case $cmd in
probe)
    out=$(probe)
    echo "$out"
    ;;
deploy)
    out=$(probe)
    disk=${3:-$(value disk "$out")}
    firmware=${4:-$(value firmware "$out")}
    [[ $disk =~ ^/dev/(sd[a-z]|vd[a-z]|xvd[a-z]|nvme[0-9]+n[0-9]+)$ ]] ||
        { echo "диск не определён или не целый диск: '${disk}' (укажите /dev/sdX, /dev/vdX, /dev/xvdX или /dev/nvmeXnY)" >&2; echo "$out" >&2; exit 2; }
    [[ $firmware == bios || $firmware == uefi ]] || { echo "прошивка: bios или uefi" >&2; exit 2; }
    [[ $disk == "$(value disk "$out")" ]] || echo "ВНИМАНИЕ: $disk — не диск корня системы ($(value root "$out"))" >&2
    drivers=$(grep '^net_driver=' <<<"$out" | cut -d= -f2 | tr '\n' ' ')
    if [[ ${FORCE:-} != 1 ]]; then
        # Драйверы сети WS-OS: virtio-net, ENA, gVNIC (PLATFORM=gce).
        grep -qwE 'virtio_net|ena|gve' <<<"$drivers" ||
            { echo "сетевая карта ($drivers) без драйвера в WS-OS: машина останется без сети (FORCE=1 — всё равно)" >&2; exit 1; }
    fi
    if [[ -z ${NET_IPV4:-} && $(value address "$out") == static ]]; then
        # Адрес системы — в секрет net/ipv4: у площадки нет DHCP.
        ipv4=$(value ipv4 "$out") gw=$(value gateway "$out") dns=$(value dns "$out")
        ip_re='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
        [[ $ipv4 =~ ^$ip_re(\.$ip_re){3}/([1-9]|[12][0-9]|3[0-2])$ && $gw =~ ^$ip_re(\.$ip_re){3}$ ]] ||
            { echo "адрес не из DHCP, и перенести его не удалось (один адрес и шлюз по умолчанию): задайте NET_IPV4 или FORCE=1" >&2; echo "$out" | grep -E '^(addr|route)=' >&2; exit 1; }
        # Ответ сервера — не доверенный: каждый DNS — адрес IPv4, иначе он
        # дописал бы свои ключи в секрет net/ipv4 (аудит 2026-12-16, H14).
        for d in $dns; do
            [[ $d =~ ^$ip_re(\.$ip_re){3}$ ]] || { echo "DNS сервера — не адрес IPv4: '$d'" >&2; exit 1; }
        done
        NET_IPV4=$(mktemp)
        trap 'rm -f -- "$NET_IPV4"' EXIT
        deploy_trash=("$NET_IPV4")
        {
            printf 'ipv4_address = "%s"\nipv4_gateway = "%s"\ndhcp = false\n' "$ipv4" "$gw"
            [[ -n ${dns// /} ]] && printf 'dns = [%s]\n' "$(printf '"%s", ' $dns | sed 's/, $//')"
        } >"$NET_IPV4"
        echo "адрес не из DHCP: в секрет net/ipv4 — $ipv4, шлюз $gw, DNS ${dns:-нет}"
    fi
    export NET_IPV4

    source tools/deploy-image.sh
    build_deploy_image "$firmware" "out/wsos-vps-$firmware.img"
    size=$(stat -c %s "$img")
    # Числа из ответа сервера — только цифры: в $(( )) bash исполнил бы
    # подстановку команды из индекса массива (`a[$(cmd)]`) на машине
    # оператора (аудит 2026-12-16, H14).
    sectors=$(value disk_bytes "$out") shm_kib=$(value shm_kib "$out")
    [[ $sectors =~ ^[0-9]{1,18}$ && $shm_kib =~ ^[0-9]{1,18}$ ]] ||
        { echo "размер диска или /dev/shm от сервера — не число: '$sectors' '$shm_kib'" >&2; exit 1; }
    disk_bytes=$((10#$sectors * 512))
    ((size <= disk_bytes)) || { echo "образ ($size байт) больше диска ($disk_bytes)" >&2; exit 1; }
    shm=$((10#$shm_kib * 1024))
    ((size * 2 < shm)) || { echo "в /dev/shm мало места: $shm байт, нужно больше $((size * 2))" >&2; exit 1; }

    echo "образ $img ($(du -h "$img" | cut -f1), $firmware) будет записан на $host:$disk поверх работающей системы; всё на этом диске будет стёрто."
    if [[ ${YES:-} != "$host" ]]; then
        read -r -p "Продолжить? Введите адрес сервера: " answer
        [[ $answer == "$host" ]] || { echo "отменено"; exit 1; }
    fi
    sum=$(sha256sum "$img" | cut -d' ' -f1)
    echo "копирование образа в /dev/shm..."
    pin
    # В образе — секреты (ключи SSH, TLS, vault/key): файл только владельцу,
    # а не 0644 для всех пользователей сервера (аудит 2026-12-16, H14).
    # Каталог — со случайным именем: известное другой пользователь сервера занял
    # бы раньше ссылкой или своим файлом.
    at=$(remote 'umask 077; find /dev/shm -maxdepth 1 -name "wsos-image.*" -type d -user "$(id -un)" -exec rm -rf {} +; mktemp -d /dev/shm/wsos-image.XXXXXXXXXX')
    [[ $at =~ ^/dev/shm/wsos-image\.[A-Za-z0-9]{10}$ ]] || { echo "каталог на сервере не создан: '$(head -c 200 <<<"$at" | tr -cd '[:print:]')'" >&2; exit 1; }
    remote "umask 077; cat >$at/wsos.img" <"$img"
    remote "echo '$sum  $at/wsos.img' | sha256sum -c --quiet" || { echo "SHA-256 образа на сервере не совпал" >&2; exit 1; }
    # Подготовка chroot в tmpfs и запуск записи отдельным сеансом: сеанс SSH
    # завершается до того, как процессы будут остановлены.
    remote "$sudo sh -s -- '$disk' '$size' '$at'" <<'EOF'
set -eu
umask 077
disk=$1 size=$2 at=$3
test -b "$disk"
[ "$(stat -c %s "$at/wsos.img")" = "$size" ]
# Остаток прерванной записи: каталог root, а не чужой с таким же именем. Пока
# /dev не отмонтирован, удалять нельзя: это /dev самой системы.
for old in $(find /dev/shm -maxdepth 1 -name 'wsos-root.*' -type d -user root); do
    for m in "$old/proc" "$old/dev"; do umount "$m" 2>/dev/null || true; done
    rm -rf --one-file-system "$old"
done
r=$(mktemp -d /dev/shm/wsos-root.XXXXXXXXXX)
mkdir -p "$r/bin" "$r/proc" "$r/dev"
for b in sh dd cmp sync sleep; do
    p=$(command -v "$b")
    cp -L "$p" "$r/bin/$b"
    for f in $(ldd "$p" 2>/dev/null | grep -o '/[^ ]*'); do
        mkdir -p "$r$(dirname "$f")"
        cp -L "$f" "$r$f"
    done
done
mv "$at/wsos.img" "$r/wsos.img"
rmdir "$at"
cat >"$r/run.sh" <<RUN
#!/bin/sh
say() { echo "<3>wsos-deploy: \$*" >/dev/kmsg 2>/dev/null || :; }
sleep 2
echo 10 >/proc/sys/kernel/panic
echo 1 >/proc/sys/kernel/sysrq
say "stopping processes, remounting file systems read-only"
kill -STOP -1
echo u >/proc/sysrq-trigger
n=0
while :; do
    rw=0
    while read -r dev mnt fs opts rest; do
        case "\$dev" in /dev/*) case ",\$opts," in *,ro,*) ;; *) rw=1 ;; esac ;; esac
    done </proc/mounts
    [ \$rw = 0 ] && break
    n=\$((n + 1))
    [ \$n -ge 40 ] && { say "file systems still writable after 20 s, writing anyway"; break; }
    sleep 0.5
done
say "writing $size bytes to $disk"
ok=0
for attempt in 1 2; do
    if dd if=/wsos.img of=$disk bs=4M conv=fsync 2>/dev/null; then
        sync
        echo 3 >/proc/sys/vm/drop_caches
        cmp -n $size /wsos.img $disk >/dev/null 2>&1 && { ok=1; break; }
    fi
    say "attempt \$attempt: verification failed"
done
if [ \$ok = 1 ]; then say "image written and verified, rebooting"; else say "image NOT verified, rebooting anyway"; fi
sleep 1
echo b >/proc/sysrq-trigger
RUN
swapoff -a 2>/dev/null || true
mount -t proc proc "$r/proc"
mount --bind /dev "$r/dev"
setsid -f chroot "$r" /bin/sh /run.sh </dev/null >/dev/null 2>&1
echo "запись запущена"
EOF
    echo "через несколько секунд машина перезагрузится в WS-OS; проверка: tools/vps-deploy.sh check $host"
    echo "ход записи — в консоли провайдера (строки wsos-deploy:), затем лог WS-OS"
    ;;
check)
    exec tools/hetzner.sh check "$host"
    ;;
*)
    sed -n '1d;/^#/!q;p' "$0"; exit 2 ;;
esac
