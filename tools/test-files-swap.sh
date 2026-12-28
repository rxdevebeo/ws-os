#!/usr/bin/env bash
# Подмена выпуска (`wsos deploy --live`), в котором порт достался другой
# программе со своим /files. Манифест в работе уже новый, а прежняя ещё
# завершается и слушает порт. Новая на время перестала слушать — отвечает
# прежняя, и X-Accel-Redirect обязан открыть файл её области, а не области новой.
#   tools/test-files-swap.sh
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip files-swap: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
source tools/env.sh
export HOST_PORT=${HOST_PORT:-18960} WSOS_RESTART=1
# Без KVM подмена — минуты: ядро считает SHA-256 базы.
slow=1
[[ ${WSOS_QEMU_ACCEL:-auto} != tcg && -w /dev/kvm ]] || slow=8
source tools/qemu-server.sh

work=out/test-files-swap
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
truncate -s 256M "$work/files.img"
truncate -s 400M "$work/releases.img"
cp userland/js/files-owner.js "$work/app/"
manifest() { # manifest ПРОГРАММА СТРОКИ_ENV
    printf '%s\n' "volume = true" "audit = true" "" "[program.$1]" \
        'command = ["/bin/bun", "/app/files-owner.js"]' 'profile = "bun"' "port = 3000" "files = true" \
        "stop_timeout_s = $((12 * slow))" "env = [\"OWNER=$1\", $2]"
}
manifest old '"STUBBORN=1"' >"$work/old.toml"
manifest new "\"OPEN_MS=$((1500 * slow))\", \"CLOSED_MS=$((5000 * slow))\"" >"$work/new.toml"
{ read -r base; read -r layer; } < <(tools/rootfs-layers.sh "$rootfs" "$work/app")
export ROOTFS=$layer BASE=$base SECRETS=$secrets MANIFEST=$work/old.toml MEMORY=2G CPU=max TIMEOUT=$((900 * slow)) \
    PROFILE=${PROFILE:-release} APP_PORT=3000 DATA_DISK=$work/data.img RELEASE_DISK=$work/releases.img FILES_DISK=$work/files.img
ask=
trap 'rm -rf "$keys"; kill $ask $qemu 2>/dev/null; wait $ask $qemu 2>/dev/null || true' EXIT
start_server files-swap
app=http://127.0.0.1:$((HOST_PORT + 2))/
# Строка «КОД ИМЯ_ПРОГРАММЫ СОДЕРЖИМОЕ»: последние два обязаны совпасть.
one() { curl -s --max-time 10 -w '\n%{http_code} %header{x-owner}\n' "$app" | tr -d '\r' | awk 'NR == 1 { body = $0 } END { print $1, $2, body }'; }
for ((i = 0; i < 100 * slow; i++)); do
    [[ $(one) == "200 old old" ]] && break
    sleep 1
done
((i < 100 * slow)) || fail "программа не отвечает: $(one)"
while :; do one; sleep 0.05; done >"$work/answers" &
ask=$!
out=$(WSOS_SSH_PORT=$((HOST_PORT + 1)) WSOS_SSH_KEY=$keys/client WSOS_SSH_INSECURE=1 WSOS_RELEASE_KEY=$work/release \
    tools/wsos deploy wsos@127.0.0.1 --untested --manifest "$work/new.toml" --base "$base" --app "$work/app" --live 2>&1) || fail "deploy --live: $out"
for ((i = 0; i < 60 * slow; i++)); do
    [[ $(tail -1 "$work/answers") == "200 new new" ]] && break
    sleep 1
done
kill $ask
((i < 60 * slow)) || fail "новая программа не отвечает: $(sort "$work/answers" | uniq -c)"
echo "     ответы: $(sort "$work/answers" | uniq -c | paste -sd';')"
# Программа могла и не отвечать, но чужого файла и отказа под своим именем быть не должно.
wrong=$(awk '$2 != "" && $2 != $3 || $1 == 404' "$work/answers" | sort | uniq -c)
[[ -z $wrong ]] || fail "файл не той программы: $wrong"
# Без ответа прежней после ответа новой того самого окна не было.
awk '$2 == "new" { seen = 1 } $2 == "old" && seen { back = 1 } END { exit !back }' "$work/answers" ||
    fail "прежняя программа не отвечала под новым манифестом: проверять было нечего"
log_settled
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
echo "ok   files-swap"
