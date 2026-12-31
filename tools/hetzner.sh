#!/usr/bin/env bash
# Развёртывание WS-OS на сервер Hetzner Cloud через rescue-систему.
#
#   tools/hetzner.sh probe  HOST              в rescue: прошивка, диски, сеть, PCI
#   tools/hetzner.sh deploy HOST DISK [bios|uefi]
#                                             собрать образ с ramdisk и записать на DISK:
#                                             server — свой диск сервера, какое бы имя он
#                                             ни получил, или /dev/sdX; на Hetzner Volume
#                                             образ не пишется
#   tools/hetzner.sh check  HOST              после загрузки WS-OS: /.wsos/healthz (или :8080/healthz), счётчики по SSH
#                                             (и приложение Bun на :3000, если оно отвечает)
#   tools/hetzner.sh rescue HOST              через API Hetzner Cloud (HETZNER_API_TOKEN в
#                                             окружении или в .env): включить rescue с ключом
#                                             SSH_KEY, перезагрузить и дождаться SSH
#   tools/hetzner.sh kvm-test HOST            в rescue: сценарии hostile (tools/test-hostile.sh)
#                                             в QEMU с KVM на процессоре сервера; диск не трогает
#
# HOSTILE=hostile-tf,hostile-rsp,hostile-sig для deploy: сценарии программы
# hostile (userland/src/bin/hostile.rs) запускаются рядом с сайтом и Bun на
# настоящем процессоре; ядро перезапускает их после каждого падения (задержка
# растёт до минуты). Итог — по SSH: `ssh HOST log 200`, метрики user_faults,
# user_restarts и timer_ticks (не сбрасывается — ядро не перезагружалось).
#
# WSOS_TEST_ROUTES=1 для deploy: тестовая сборка с /metrics для всех (замеры
# tools/test-load.sh снимают счётчики по HTTP) и /test/stream. Только на время
# замера.
#
# WSOS_TLS_CERT=cert.pem WSOS_TLS_KEY=key.pem для deploy с BUN=1: терминатор
# TLS на порту 443 (userland/tls-rs, tools/tls-rs.sh). Сертификат выпускается снаружи
# (например, Let's Encrypt с проверкой DNS-01) и передаётся при каждом
# развёртывании вместе с ключом хоста SSH в разделе secrets ramdisk; в ядро и
# в репозиторий они не попадают, локальный образ после записи удаляется.
#
# WSOS_SECRETS_DIR=каталог для deploy (по умолчанию ~/.config/wsos/secrets):
# файлы — в раздел secrets как есть: audit/key, vault/key, program/APP/ИМЯ.
# SEAL=1 для deploy на машину с TPM и UEFI: закрытых секретов в образе нет, их
# после первой загрузки передаёт tools/secrets-send.sh. У
# Hetzner Cloud TPM нет: tpm = "required" там не даст программам запуститься.
# MANIFEST=manifests/….toml для deploy: манифест образа (программы, профили
# вызовов, порты, исходящие, бюджеты, задания; см. manifests/). Без
# него манифест синтезируется из BUN=1, APP и WSOS_TLS_CERT с профилем bun:
# приложению не разрешены исходящие соединения.
#
# APP=load.js для deploy с BUN=1: вместо demo.js — приложение для
# tools/test-load.sh (TARGET=HOST tools/test-load.sh — сценарии против сервера).
#
# BUN=1 для deploy: в образ кладётся rootfs с Bun (tools/bun-rootfs.sh; сборка
# под musl, LIBC=glibc — под glibc), ядро
# запускает userland/js/demo.js — Bun.serve на порту 3000. Bun нужно 2 ГиБ
# памяти и AVX2 (у CX23 — 4 ГБ).
#
# Порядок:
#   1. В Hetzner Console у сервера: Rescue → Enable rescue & power cycle
#      (с вашим SSH-ключом). Сервер загрузится в rescue-систему.
#   2. tools/hetzner.sh probe HOST — посмотреть прошивку (BIOS или UEFI) и диск.
#   3. tools/hetzner.sh deploy HOST server bios — записать образ (всё на диске
#      будет стёрто) и перезагрузить. Rescue отключается сам после перезагрузки.
#   4. tools/hetzner.sh check HOST. Лог ядра — в веб-консоли сервера (экран).
#
# Сайт грузится как ramdisk: диски облачных серверов не AHCI, драйвера для
# них в WS-OS пока нет. Сеть — по DHCP (адрес /32, шлюз 172.31.1.1).
set -euo pipefail
cd "$(dirname "$0")/.."

cmd=${1:-}
host=${2:-}
[[ -n $cmd && -n $host ]] || { sed -n '1d;/^#/!q;p' "$0"; exit 2; }
# Адрес идёт в ssh, ssh-keygen и команды на сервере: только адрес или имя
# хоста (аудит 2026-12-17, P2-L6).
[[ $host =~ ^[A-Za-z0-9][A-Za-z0-9.:-]*$ ]] || { echo "адрес сервера: IPv4, IPv6 или имя хоста" >&2; exit 2; }
# У rescue-системы при каждом включении новый ключ хоста, и Hetzner его не
# сообщает: ключ закрепляется при первом входе (TOFU) в отдельном файле
# ($rescue_known), дальше — строгая проверка: подмена на следующих шагах
# (probe → deploy, где пишется образ с секретами) — отказ. Команда rescue
# забывает прежний ключ хоста (новое включение — новый ключ); rescue,
# включённую в консоли Hetzner, — забыть вручную:
#   ssh-keygen -R HOST -f ~/.cache/wsos/rescue_known_hosts
# RESCUE_FINGERPRINT=SHA256:… — сверить ключ и при первом входе (отпечаток
# виден в веб-консоли сервера: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub);
# deploy без него отказывается (RESCUE_TOFU=1 — принять ключ без сверки).
# Для самой WS-OS (check) ключ хоста известен — он берётся из
# ~/.config/wsos/ssh (WSOS_SSH_DIR), и проверка строгая.
rescue_known=${XDG_CACHE_HOME:-$HOME/.cache}/wsos/rescue_known_hosts
mkdir -p "$(dirname "$rescue_known")"
ssh_opts=(-o ServerAliveInterval=15 -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$rescue_known" -o HashKnownHosts=no
    -o HostKeyAlgorithms=ssh-ed25519 -o LogLevel=ERROR)
# Сверить закреплённый ключ хоста с RESCUE_FINGERPRINT (если задан).
pin_check() {
    [[ -n ${RESCUE_FINGERPRINT:-} ]] || return 0
    local got
    got=$(ssh-keygen -l -F "$1" -f "$rescue_known" 2>/dev/null | awk '/ED25519/ { print $3 }' | head -n 1)
    [[ $got == "$RESCUE_FINGERPRINT" ]] || {
        echo "ключ хоста $1: $got, ожидался $RESCUE_FINGERPRINT — отказ" >&2
        ssh-keygen -q -R "$1" -f "$rescue_known" >/dev/null 2>&1 || true
        exit 1
    }
}
# Первый вход в rescue: закрепить ключ и сверить его до того, как туда
# уйдёт что-либо (образ с секретами).
rescue_pin() {
    ssh "${ssh_opts[@]}" "root@$host" true || { echo "rescue-система $host не отвечает (или сменила ключ хоста — см. выше)" >&2; exit 1; }
    pin_check "$host"
}
# Вход по ключу (SSH_KEY=~/.ssh/wsos_hetzner, если ключ не из стандартных
# ~/.ssh/id_*) или по паролю rescue-системы: его спрашивает сам ssh, скрипт
# пароль не принимает и не хранит. С паролем probe спросит его один раз,
# deploy — тоже один раз (запись и перезагрузка в одном сеансе).
[[ -n ${SSH_KEY:-} ]] && ssh_opts+=(-i "$SSH_KEY" -o IdentitiesOnly=yes)
port=$(awk '/HTTP_PORT:/ { gsub(";", ""); print $NF }' kernel/src/config.rs)

# hapi МЕТОД ПУТЬ [JSON] — запрос к API Hetzner Cloud; токен не выводится.
hapi() {
    # .env не исполняется: из него берётся только значение HETZNER_API_TOKEN.
    [[ -n ${HETZNER_API_TOKEN:-} || ! -f .env ]] || HETZNER_API_TOKEN=$(sed -n 's/^[[:space:]]*\(export[[:space:]]\+\)\?HETZNER_API_TOKEN=["'\'']\?\([A-Za-z0-9]*\)["'\'']\?[[:space:]]*$/\2/p' .env | tail -n 1)
    [[ -n ${HETZNER_API_TOKEN:-} ]] || { echo "нет HETZNER_API_TOKEN (окружение или .env)" >&2; exit 1; }
    curl --silent --show-error --fail-with-body -X "$1" -H @<(printf 'Authorization: Bearer %s\n' "$HETZNER_API_TOKEN") \
        -H "Content-Type: application/json" ${3:+--data "$3"} "https://api.hetzner.cloud/v1$2"
}

case $cmd in
rescue)
    [[ -n ${SSH_KEY:-} ]] || { echo "укажите SSH_KEY — ключ, зарегистрированный в Hetzner" >&2; exit 2; }
    id=$(hapi GET /servers | python3 -c "import json,sys; print(next(s['id'] for s in json.load(sys.stdin)['servers'] if s['public_net']['ipv4']['ip'] == sys.argv[1]))" "$host") ||
        { echo "сервер $host не найден в проекте" >&2; exit 1; }
    fp=$(ssh-keygen -E md5 -lf "$SSH_KEY" | cut -d' ' -f2 | sed 's/^MD5://')
    key=$(hapi GET /ssh_keys | python3 -c "import json,sys; print(next(k['id'] for k in json.load(sys.stdin)['ssh_keys'] if k['fingerprint'] == sys.argv[1]))" "$fp") ||
        { echo "ключ $SSH_KEY ($fp) не зарегистрирован в Hetzner" >&2; exit 1; }
    into_rescue() {
        hapi POST "/servers/$id/actions/enable_rescue" "{\"type\":\"linux64\",\"ssh_keys\":[$key]}" >/dev/null || [[ ${1:-} == again ]]
        # Новая rescue-система — новый ключ хоста: прежний забыть, новый
        # закрепится при первом входе ниже.
        ssh-keygen -q -R "$host" -f "$rescue_known" >/dev/null 2>&1 || true
        hapi POST "/servers/$id/actions/reset" >/dev/null
    }
    into_rescue
    echo "сервер $id: rescue включён, перезагрузка..."
    sleep 20
    for try in $(seq 60); do
        # Rescue-система бывает поднимается без SSH: порт 22 отвергает
        # соединения, пока сервер не перезагрузить ещё раз.
        [[ $try != 30 ]] || { echo "rescue-система молчит, перезагрузка ещё раз..."; into_rescue again; sleep 20; }
        ssh "${ssh_opts[@]}" -o ConnectTimeout=5 -o BatchMode=yes "root@$host" true 2>/dev/null && {
            pin_check "$host"
            echo "rescue-система готова, ключ хоста: $(ssh-keygen -l -F "$host" -f "$rescue_known" | awk '/ED25519/ { print $3 }')"
            exit 0
        }
        sleep 5
    done
    echo "rescue-система не ответила за 5 минут" >&2; exit 1
    ;;
probe)
    rescue_pin
    ssh "${ssh_opts[@]}" "root@$host" bash -s <<'EOF'
echo "== прошивка: $([ -d /sys/firmware/efi ] && echo UEFI || echo BIOS)"
echo "== диски"; lsblk -d -o NAME,SIZE,MODEL,TRAN
echo "== контроллеры дисков и сеть (PCI)"; lspci -nn | grep -i -E "ethernet|network|scsi|sata|ahci|storage|virtio" || true
echo "== драйверы"; for d in /sys/class/net/*/device/driver /sys/block/*/device/driver; do [ -e "$d" ] && echo "$d -> $(basename "$(readlink -f "$d")")"; done
echo "== адрес и маршруты"; ip -4 addr show scope global; ip -4 route
EOF
    ;;
deploy)
    disk=${3:-}
    firmware=${4:-bios}
    # Образ несёт все секреты сервера: ключ rescue сверяется с отпечатком, а
    # не принимается при первом входе (аудит 2026-12-17, P2-H7).
    # RESCUE_TOFU=1 — принять ключ без сверки, на свой риск.
    [[ -n ${RESCUE_FINGERPRINT:-} || ${RESCUE_TOFU:-0} == 1 ]] || {
        echo "укажите RESCUE_FINGERPRINT=SHA256:… — отпечаток ключа rescue из веб-консоли сервера:" >&2
        echo "  ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub; без сверки — RESCUE_TOFU=1" >&2
        exit 2
    }
    # Только имя целого диска: значение попадает в команду на rescue-системе.
    [[ $disk == server || $disk =~ ^/dev/(sd[a-z]|vd[a-z]|xvd[a-z]|nvme[0-9]+n[0-9]+)$ ]] ||
        { echo "укажите диск: server (свой диск сервера) или целый /dev/sdX, /dev/vdX, /dev/xvdX или /dev/nvmeXnY (см. probe)" >&2; exit 2; }
    [[ $firmware == bios || $firmware == uefi ]] || { echo "прошивка: bios или uefi" >&2; exit 2; }
    source tools/deploy-image.sh
    build_deploy_image "$firmware" "out/wsos-hetzner-$firmware.img"
    echo "образ $img ($(du -h "$img" | cut -f1)) будет записан на $host:$disk; всё на этом диске будет стёрто."
    read -r -p "Продолжить? Введите адрес сервера: " answer
    [[ $answer == "$host" ]] || { echo "отменено"; exit 1; }
    # Сначала образ копируется в память rescue-системы и сверяется по SHA-256,
    # затем записывается на диск на самом сервере: обрыв соединения во время
    # копирования не оставляет диск записанным наполовину.
    sum=$(sha256sum "$img" | cut -d' ' -f1)
    echo "копирование образа в rescue-систему..."
    rescue_pin
    # Образ несёт секреты: файл только для root, после записи — удалить.
    ssh "${ssh_opts[@]}" "root@$host" "umask 077; cat >/tmp/wsos.img" <"$img"
    ssh "${ssh_opts[@]}" "root@$host" "set -e
        trap 'rm -f /tmp/wsos.img' EXIT
        echo '$sum  /tmp/wsos.img' | sha256sum -c --quiet
        # Подключённый том бывает и /dev/sda: имена зависят от порядка загрузки.
        volume() { lsblk -dno VENDOR \"\$1\" | grep -qw HC; }
        disk='$disk'
        if [ \"\$disk\" = server ]; then
            disk=
            for d in \$(lsblk -dnpo NAME,TYPE | awk '\$2 == \"disk\" { print \$1 }'); do
                ! volume \"\$d\" || continue
                [ -z \"\$disk\" ] || { echo \"у сервера не один свой диск: \$disk и \$d, назовите нужный\" >&2; exit 1; }
                disk=\$d
            done
        fi
        test -b \"\$disk\"
        ! volume \"\$disk\" || { echo \"\$disk — подключённый том Hetzner: образ на него не пишется\" >&2; exit 1; }
        echo \"диск: \$disk\"
        dd if=/tmp/wsos.img of=\"\$disk\" bs=4M conv=fsync status=none
        sync
        cmp -n \$(stat -c %s /tmp/wsos.img) /tmp/wsos.img \"\$disk\"
        rm -f /tmp/wsos.img
        echo 'образ записан и сверен с диском'
        # setsid: перезагрузка не должна завершиться вместе с сеансом SSH.
        setsid -f sh -c 'sleep 2; reboot' </dev/null >/dev/null 2>&1"
    echo "записано, сервер перезагружается; проверка: tools/hetzner.sh check $host"
    ;;
kvm-test)
    # Без KVM в rescue сценарии пошли бы в TCG, как на машине сборки, и ничего
    # нового не показали бы. У серверов CX (AMD EPYC-Rome) вложенной
    # виртуализации нет: флага svm и /dev/kvm нет.
    rc=0
    rescue_pin
    ssh "${ssh_opts[@]}" "root@$host" "test -e /dev/kvm" || rc=$?
    ((rc != 255)) || { echo "нет входа в rescue-систему $host" >&2; exit 1; }
    ((rc == 0)) || { echo "в rescue-системе $host нет /dev/kvm (вложенная виртуализация недоступна)" >&2; exit 1; }
    # Образы собираются здесь, в rescue ставится только QEMU (apt).
    tools/content.sh >/dev/null
    source tools/env.sh
    cargo build -q -p wsos-userland --target x86_64-unknown-none --release --target-dir "$WSOS_TARGET_DIR"
    dir=out/hostile-kvm
    rm -rf "$dir"; mkdir -p "$dir"
    for name in hostile hostile-tf hostile-rsp hostile-sig; do
        FEATURES=user-init WSOS_USER_INIT=$WSOS_TARGET_DIR/x86_64-unknown-none/release/hostile \
            WSOS_USER_INIT_NAME=$name FIRMWARE=bios RAMDISK=out/content.img OUT=$dir/$name.img \
            tools/build.sh >/dev/null
    done
    cp tools/hostile-run.sh "$dir/"
    tar -C out -czf - hostile-kvm | ssh "${ssh_opts[@]}" "root@$host" "set -e
        rm -rf /tmp/hostile-kvm; tar -C /tmp -xzf -
        command -v qemu-system-x86_64 >/dev/null || {
            echo 'установка QEMU...'
            DEBIAN_FRONTEND=noninteractive apt-get -qq update >/dev/null
            DEBIAN_FRONTEND=noninteractive apt-get -qq install -y qemu-system-x86 >/dev/null
        }"
    ssh "${ssh_opts[@]}" "root@$host" "bash /tmp/hostile-kvm/hostile-run.sh /tmp/hostile-kvm"
    ;;
check)
    # Здоровье — у входной точки программ: мест там больше, чем на порту ядра,
    # а сам он может быть закрыт `http_allow`. Без программ — порт ядра.
    health=
    for _ in $(seq 60); do
        for at in "http://$host:3000/.wsos/healthz" "https://$host/.wsos/healthz" "http://$host/.wsos/healthz" \
            "http://$host:$port/healthz"; do
            curl --silent --insecure --fail --max-time 2 "$at" >/dev/null && { health=$at; break 2; }
        done
        sleep 2
    done
    [[ -n $health ]] || { echo "нет ответа ни на /.wsos/healthz программ, ни на :$port/healthz" >&2; exit 1; }
    echo "здоровье: $health"
    # /metrics снаружи закрыт (находка 16): счётчики — через консоль SSH.
    code=$(curl --silent --output /dev/null --write-out '%{http_code}' --max-time 5 "http://$host:$port/metrics")
    [[ $code == 404 || $code == 000 ]] || echo "ВНИМАНИЕ: /metrics снаружи отвечает $code (сборка с WSOS_TEST_ROUTES=1?)" >&2
    ssh_dir=${WSOS_SSH_DIR:-${XDG_CONFIG_HOME:-$HOME/.config}/wsos/ssh}
    known=$(mktemp)
    trap 'rm -f "$known"' EXIT
    [[ -f ${WSOS_KNOWN_HOSTS:-$ssh_dir/known_hosts} ]] && cat "${WSOS_KNOWN_HOSTS:-$ssh_dir/known_hosts}" >"$known"
    [[ -f $ssh_dir/host_ed25519.pub ]] && echo "$host $(cut -d' ' -f1,2 "$ssh_dir/host_ed25519.pub")" >>"$known"
    wsos_opts=(-o StrictHostKeyChecking=yes -o UserKnownHostsFile="$known" -o LogLevel=ERROR)
    [[ -n ${SSH_KEY:-} ]] && wsos_opts+=(-i "$SSH_KEY" -o IdentitiesOnly=yes)
    ssh "${wsos_opts[@]}" "root@$host" metrics | grep -E "^(conn_active|req_window_[a-z0-9_]+|cpu_idle_pct|heap_used|stack_peak) "
    if curl --silent --fail --max-time 20 "http://$host:3000/" ; then
        curl --silent --fail --max-time 5 "http://$host:3000/json"; echo
        curl --silent --max-time 10 "http://$host:3000/loop"; echo
    fi
    ;;
*)
    sed -n '1d;/^#/!q;p' "$0"; exit 2 ;;
esac
