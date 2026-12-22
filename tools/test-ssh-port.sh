#!/usr/bin/env bash
# Порт SSH из манифеста (`ssh_port`) в QEMU, сборка с пробой 20 с
# (FEATURES=short-trial). Машина начинает с порта 22:
#   - wsos deploy через проброс не гадает, куда проброшен новый порт;
#   - на новом порту никто не вошёл — проба отменена, снова порт 22;
#   - wsos deploy переходит на 2222 и подтверждает: 22 закрыт, status идёт
#     через 2222, бан адреса консоль не закрывает;
#     (шлюз QEMU в этой сборке не доверенный, иначе бана ему нет);
#   - release rollback возвращает прежний выпуск и порт 22;
#   - ssh_allow действует на новом порту.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip ssh-port: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
source tools/env.sh
export HOST_PORT=${HOST_PORT:-18880} WSOS_RESTART=1
# Без KVM загрузка выпуска — минуты: ядро дважды считает SHA-256 базы.
slow=1
[[ ${WSOS_QEMU_ACCEL:-auto} != tcg && -w /dev/kvm ]] || slow=8
source tools/qemu-server.sh

work=out/test-ssh-port
keys=$work/ssh
secrets=$work/secrets
rm -rf "$work"
mkdir -p "$keys" "$secrets/release" "$secrets/audit" "$work/app"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
python3 -c 'import secrets; print(secrets.token_hex(32))' >"$secrets/audit/key"
ssh-keygen -q -t ed25519 -N "" -C release -f "$work/release"
cp "$work/release.pub" "$secrets/release/ed25519.pub"
truncate -s 160M "$work/data.img"
truncate -s 400M "$work/releases.img"
echo 'Bun.serve({ port: Number(process.env.PORT), fetch: () => new Response("app") });' >"$work/app/app.js"
manifest() { # manifest ФАЙЛ СТРОКА...
    local out=$1
    shift
    { printf '%s\n' "$@" "volume = true" "audit = true" "" "[program.app]" \
        'command = ["/bin/bun", "/app/app.js"]' 'profile = "bun"' "port = 3000"; } >"$out"
}
manifest "$work/old.toml"
manifest "$work/new.toml" "ssh_port = 2222" 'ssh_allow = ["10.0.2.0/24"]'
manifest "$work/closed.toml" "ssh_port = 2222" 'ssh_allow = ["198.51.100.0/24"]'
{ read -r base; read -r layer; } < <(tools/rootfs-layers.sh "$rootfs" "$work/app")
export ROOTFS=$layer BASE=$base SECRETS=$secrets MANIFEST=$work/old.toml MEMORY=2G CPU=max TIMEOUT=$((2400 * slow)) \
    APP_PORT=3000 TLS_PORT=2222 DATA_DISK=$work/data.img RELEASE_DISK=$work/releases.img \
    FEATURES=short-trial QEMU_REBOOT=1 WSOS_TRUST_GATEWAY=0
trap 'rm -rf "$keys"; kill $qemu 2>/dev/null; wait $qemu 2>/dev/null || true' EXIT
p22=$((HOST_PORT + 1)) p2222=$((HOST_PORT + 3)) app_url=http://127.0.0.1:$((HOST_PORT + 2))
console() { # console ПОРТ КОМАНДА...
    timeout 60 ssh -F /dev/null -p "$1" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "${@:2}" </dev/null
}
deploy() { # deploy МАНИФЕСТ ПАРАМЕТРЫ...
    WSOS_SSH_KEY=$keys/client WSOS_SSH_INSECURE=1 WSOS_RELEASE_KEY=$work/release \
        tools/wsos deploy wsos@127.0.0.1 --untested --manifest "$1" --base "$base" --app "$work/app" "${@:2}" 2>&1
}
until_ok() { # until_ok СЕКУНД КОМАНДА...
    local end=$((SECONDS + $1))
    shift
    while ((SECONDS < end)); do
        "$@" >/dev/null 2>&1 && return 0
        sleep 1
    done
    return 1
}
ready() { [[ $(curl -s --max-time 3 "$app_url/") == app ]]; }
boots() { grep -ac 'ssh: listening on port' "$log" || true; }
booted() { (($(boots) > $1)); }

start_server ssh-port
until_ok $((200 * slow)) ready || fail "программа не отвечает"
console "$p22" uptime >/dev/null || fail "нет входа на 22"
console "$p2222" uptime >/dev/null 2>&1 && fail "порт 2222 открыт до смены"

out=$(WSOS_SSH_PORT=$p22 deploy "$work/new.toml") && fail "выкатка не спросила про проброс: $out"
grep -q WSOS_SSH_PORT_NEW <<<"$out" || fail "нет подсказки о пробросе: $out"
echo "ok   проброшенный порт: выкатка остановлена до подписи"

out=$(WSOS_SSH_PORT=$p22 WSOS_SSH_PORT_NEW=$p2222 deploy "$work/new.toml" --no-reboot) || fail "release set: $out"
n=$(boots)
console "$p22" reboot >/dev/null || true
until_ok $((240 * slow)) booted "$n" || fail "нет загрузки на пробу"
grep -aq 'ssh: listening on port 2222' "$log" || fail "проба не на 2222"
until_ok $((240 * slow)) booted $((n + 1)) || fail "проба без входа не отменена: $(tail -3 "$log")"
grep -aq 'nobody has logged in on the new SSH port 2222' "$log" || fail "нет причины отмены"
until_ok $((120 * slow)) console "$p22" uptime || fail "порт 22 не вернулся"
echo "ok   никто не вошёл на новый порт: проба отменена, снова 22"

until_ok $((200 * slow)) ready || fail "программа не отвечает после отмены"
# Откатывать можно только на выпуск, а машина начала с образа.
out=$(WSOS_SSH_PORT=$p22 deploy "$work/old.toml" --check "$app_url/") || fail "выпуск на 22: $out"
out=$(WSOS_SSH_PORT=$p22 WSOS_SSH_PORT_NEW=$p2222 deploy "$work/new.toml" --check "$app_url/") || fail "выкатка на 2222: $out"
grep -q 'SSH is on port 2222 now' <<<"$out" || fail "выкатка не сказала о порте: $out"
WSOS_SSH_KEY=$keys/client WSOS_SSH_INSECURE=1 WSOS_SSH_PORT=$p2222 tools/wsos status wsos@127.0.0.1 >/dev/null || fail "status через 2222"
console "$p22" uptime >/dev/null 2>&1 && fail "порт 22 открыт после смены"
out=$(console "$p2222" ban 10.0.2.2 600 hard 2>&1) || fail "ban: $out"
ready && fail "бан не действует"
console "$p2222" uptime >/dev/null || fail "бан закрыл консоль на 2222"
console "$p2222" unban 10.0.2.2 >/dev/null || fail "unban"
echo "ok   порт 2222: выкатка, проверка, status; 22 закрыт, бан консоль не закрывает"

out=$(console "$p2222" release rollback 2>&1) || fail "release rollback: $out"
console "$p2222" reboot >/dev/null || true
until_ok $((240 * slow)) console "$p22" uptime || fail "откат не вернул порт 22"
console "$p2222" uptime >/dev/null 2>&1 && fail "после отката открыт 2222"
echo "ok   откат: снова порт 22"

until_ok $((200 * slow)) ready || fail "программа не отвечает после отката"
# Возвращённый выпуск — снова на пробе: пока она идёт, новый не записать.
if console "$p22" release | grep -q "on its trial boot\|trial boot"; then
    out=$(console "$p22" release confirm 2>&1) || fail "release confirm после отката: $out"
fi
WSOS_SSH_PORT=$p22 WSOS_SSH_PORT_NEW=$p2222 deploy "$work/closed.toml" --no-reboot >"$work/closed.txt" ||
    fail "release set с узким списком: $(cat "$work/closed.txt")"
n=$(boots)
console "$p22" reboot >/dev/null || true
until_ok $((240 * slow)) booted "$n" || fail "нет загрузки с узким списком"
until_ok 15 ready || true
console "$p2222" uptime >/dev/null 2>&1 && fail "ssh_allow не действует на 2222"
until_ok $((240 * slow)) booted $((n + 1)) || fail "закрытый списком порт не отменил пробу"
until_ok $((120 * slow)) console "$p22" uptime || fail "порт 22 не вернулся"
echo "ok   ssh_allow действует на новом порту, закрытая им проба отменена"
grep -aq "EXCEPTION\|panicked" "$log" && fail "ошибка в логе ядра"
true
