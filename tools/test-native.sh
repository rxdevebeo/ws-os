#!/usr/bin/env bash
# Статические программы musl на WS-OS в QEMU, профиль native
# (manifests/native.toml), два ядра, обе под печатью:
#   - сервис на axum с SQLite на /db (userland/native): запись и чтение,
#     файлы, таймер, пул потоков, отказ в исполняемой памяти и в запуске
#     программы;
#   - Vaultwarden (tools/native/vaultwarden.sh): вход администратора,
#     приглашение, список пользователей;
#   - сброс машины: записи, пользователь и ключ подписи на месте.
# Вызовов вне профиля быть не должно. Нужен tools/fetch-native.sh; без него
# тест пропускается. ONLY=demo — без Vaultwarden (его первая сборка — минуты).
set -euo pipefail
cd "$(dirname "$0")/.."
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
[[ -x $cache/dl-native/bin/musl-gcc ]] || { echo "skip native: нет musl-gcc (tools/fetch-native.sh)"; exit 0; }
only=${ONLY:-all}
source tools/qemu-server.sh
mkdir -p out
manifest=out/test-native.toml
# Одноразовый токен: машина слушает только петлю хоста.
token=$(head -c 24 /dev/urandom | base64)
if [[ $only == demo ]]; then
    sed '/^\[program.vault\]/,$d' manifests/native.toml >"$manifest"
    rootfs=$(tools/native-rootfs.sh)
else
    sed "s#{ADMIN_TOKEN}#$token#" manifests/native.toml >"$manifest"
    rootfs=$(PROGRAMS=$(tools/native/vaultwarden.sh) tools/native-rootfs.sh)
fi
slow=1
[[ ${WSOS_QEMU_ACCEL:-auto} != tcg && -w /dev/kvm ]] || slow=6
disk=out/test-native-db.img
export ROOTFS=$rootfs MANIFEST=$manifest MEMORY=${MEMORY:-1G} SMP=${SMP:-2} CPU=max TIMEOUT=$((300 * slow)) \
    APP_PORT=3000 FILES_DISK=$disk MACHINE=q35 WSOS_RESTART=1
app=http://127.0.0.1:$((HOST_PORT + 2))
vault=http://127.0.0.1:$((HOST_PORT + 5))
cookie=$(mktemp)
said() { tr -d '\r' <"$log" | grep -a "$1" | tail -"${2:-6}"; }
get() { curl -sS --fail-with-body --max-time $((30 * slow)) "$@"; }
wait_http() { # АДРЕС ПРОГРАММА
    for ((i = 0; i < 120 * slow; i++)); do
        curl -sf -o /dev/null --max-time 10 "$1" && return 0
        ! grep -aq "outside profile" "$log" || break
        sleep 1
    done
    fail "$2 не отвечает: $(said "$2" 8)"
}
wait_sealed() {
    for ((i = 0; i < 30 * slow; i++)); do
        ! grep -aq "$1\[[0-9]*\]: listening: sealed" "$log" || return 0
        sleep 1
    done
    fail "$1 не запечатан: $(said "$1" 4)"
}
clean_log() {
    ! tr -d '\r' <"$log" | grep -a "outside profile\|exited with code\|killed\|fork) is not supported\|EXCEPTION\|panic" | head -5 | grep . ||
        fail "в логе: вызов вне профиля, падение программы или ошибка ядра"
    local denied
    denied=$(metric user_syscall_denied)
    [[ $denied == 0 ]] || fail "user_syscall_denied = $denied"
}
notes() { get "$app/notes" | python3 -I -c 'import json, sys; n = json.load(sys.stdin); print(len(n), n[0]["text"])'; }
boot() {
    start_server native "$@"
    wait_http "$app/healthz" demo
    wait_sealed demo
    [[ $only != demo ]] || return 0
    qmp human-monitor-command "{\"command-line\": \"hostfwd_add n0 tcp:127.0.0.1:$((HOST_PORT + 5))-10.0.2.15:3001\"}" >/dev/null
    wait_http "$vault/alive" vault
    wait_sealed vault
    get -o /dev/null -c "$cookie" --data-urlencode "token=$token" "$vault/admin" || fail "вход администратора: $(said vault)"
}
users() { get -b "$cookie" "$vault/admin/users"; }
rm -f "$disk"
truncate -s 1G "$disk"
boot

for i in $(seq 20); do get -o /dev/null -d "заметка $i" "$app/notes" || fail "запись $i: $(said demo)"; done
[[ $(notes) == "20 заметка 20" ]] || fail "чтение: $(notes)"
[[ $(get "$app/file?size=3000000") == 3000000 ]] || fail "файл в /tmp"
[[ $(get "$app/sleep?ms=200") == slept ]] || fail "таймер"
get -o /dev/null -Z "$app/cpu?[1-4]" || fail "пул потоков"
echo "ok   native axum и SQLite на /db: 20 записей, файл 3 МБ, таймер, пул потоков; под печатью"
[[ $(get "$app/exec") == denied ]] || fail "исполняемая память разрешена"
quiet=$(metric user_syscall_quiet)
[[ $(get "$app/spawn") == refused ]] || fail "запуск программы не отклонён"
(($(metric user_syscall_quiet) > quiet)) || fail "запуск программы: нет тихого ENOSYS"
get -o /dev/null "$app/healthz" || fail "сервис не пережил отказ"
echo "ok   native: mmap с PROT_EXEC отклонён, запуск программы отклонён, сервис работает"

if [[ $only != demo ]]; then
    get -o /dev/null "$vault/api/config" || fail "vaultwarden /api/config"
    get -o /dev/null -b "$cookie" -H 'Content-Type: application/json' -d '{"email":"user@example.test"}' \
        "$vault/admin/invite" || fail "приглашение: $(said vault)"
    [[ $(users) == *user@example.test* ]] || fail "нет приглашённого пользователя"
    echo "ok   native Vaultwarden: вход администратора, приглашение, список пользователей; под печатью"
fi
clean_log
kill -9 "$qemu"
wait "$qemu" 2>/dev/null || true
cp "$log" "$log.boot1"

created=$(grep -ac "Private key .* created correctly" "$log" || true)
boot out/test-native.img
[[ $(notes) == "20 заметка 20" ]] || fail "записи после сброса: $(notes)"
get -o /dev/null -d "после сброса" "$app/notes" || fail "запись после сброса"
if [[ $only != demo ]]; then
    [[ $(users) == *user@example.test* ]] || fail "пользователь не пережил сброс"
    again=$(grep -ac "Private key .* created correctly" "$log" || true)
    [[ $created == 1 && $again == 0 ]] || fail "ключ подписи создан $created раз, после сброса ещё $again"
fi
clean_log
rm -f "$cookie"
echo "ok   native: после сброса машины данные на месте, запись идёт; вне профиля 0, тихих ENOSYS $(metric user_syscall_quiet)"
kill "$qemu"
wait "$qemu" 2>/dev/null || true
