#!/usr/bin/env bash
# Проба выпуска с долгим заданием `before` в QEMU, сборка с пробой 20 с
# (FEATURES=short-trial): срок пробы считается с конца задания (kernel/src/boot.rs,
# `confirm_later`). Раньше миграция длиннее срока обрывалась посреди работы:
# программа ещё не слушает — проба отменена, машина перезагружена.
#   - задание втрое дольше срока пробы: выпуск подтверждается, перезагрузок нет;
#   - `release --json` называет идущее задание;
#   - задание падает и повторяется: проба отменена не позже `timeout_s` и срока.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip trial-jobs: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
source tools/env.sh
export HOST_PORT=${HOST_PORT:-18900} WSOS_RESTART=1
# Без KVM загрузка выпуска — минуты: ядро дважды считает SHA-256 базы.
slow=1
[[ ${WSOS_QEMU_ACCEL:-auto} != tcg && -w /dev/kvm ]] || slow=8
source tools/qemu-server.sh

work=out/test-trial-jobs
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
echo 'await Bun.sleep(Number(process.argv[2]) * 1000); process.exit(Number(process.argv[3]));' >"$work/app/migrate.js"
manifest() { # manifest ФАЙЛ [СЕКУНД КОД]
    {
        printf '%s\n' "volume = true" "audit = true" "" "[program.app]" \
            'command = ["/bin/bun", "/app/app.js"]' 'profile = "bun"' "port = 3000"
        [[ -z ${2:-} ]] || printf '%s\n' "" "[job.migrate]" "command = [\"/bin/bun\", \"/app/migrate.js\", \"$2\", \"$3\"]" \
            'profile = "bun"' 'before = "app"' "timeout_s = 120"
    } >"$1"
}
manifest "$work/plain.toml"
manifest "$work/long.toml" 60 0
manifest "$work/broken.toml" 15 3
{ read -r base; read -r layer; } < <(tools/rootfs-layers.sh "$rootfs" "$work/app")
export ROOTFS=$layer BASE=$base SECRETS=$secrets MANIFEST=$work/plain.toml MEMORY=2G CPU=max TIMEOUT=$((2400 * slow)) \
    APP_PORT=3000 DATA_DISK=$work/data.img RELEASE_DISK=$work/releases.img \
    FEATURES=short-trial QEMU_REBOOT=1
trap 'rm -rf "$keys"; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
p22=$((HOST_PORT + 1)) app_url=http://127.0.0.1:$((HOST_PORT + 2))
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

start_server trial-jobs
until_ok $((200 * slow)) ready || fail "программа не отвечает"

stage() { # stage МАНИФЕСТ: выпуск записан, машина загружается на пробу
    local out n
    out=$(WSOS_SSH_PORT=$p22 deploy "$1" --no-reboot) || fail "release set: $out"
    n=$(boots)
    console "$p22" reboot >/dev/null || true
    until_ok $((240 * slow)) booted "$n" || fail "нет загрузки на пробу"
}
stage "$work/long.toml"
n=$(boots)
until_ok $((60 * slow)) log_has 'job migrate: /bin/bun' || fail "задание не началось"
state=$(console "$p22" release --json)
over() { log_has 'job migrate: exited with code' || booted "$n"; }
until_ok $((120 * slow)) over || fail "задание не закончилось: $(tail -3 "$log")"
booted "$n" && fail "проба отменена посреди задания: $(grep -a 'trial release' "$log" | tail -1)"
log_has 'job migrate: exited with code 0' || fail "задание оборвано: $(tail -3 "$log")"
grep -q '"before_jobs":\["migrate"\]' <<<"$state" || fail "release --json не назвал задание: $state"
until_ok $((120 * slow)) ready || fail "программа не отвечает после задания"
confirmed() { console "$p22" release --json | grep -q '"trial":false'; }
until_ok $((120 * slow)) confirmed || fail "выпуск не подтверждён: $(tail -3 "$log")"
(($(boots) == n)) || fail "проба отменена посреди задания"
echo "ok   задание втрое дольше срока пробы: выпуск подтверждён без перезагрузки"

stage "$work/broken.toml"
n=$(boots)
until_ok $((300 * slow)) booted "$n" || fail "проба с падающим заданием не отменена: $(tail -3 "$log")"
log_has 'trial release unhealthy after' || fail "нет причины отмены"
until_ok $((200 * slow)) ready || fail "прежний выпуск не отвечает"
echo "ok   падающее задание: проба отменена, работает прежний выпуск"
grep -aq "EXCEPTION\|panicked" "$log" && fail "ошибка в логе ядра"
true
