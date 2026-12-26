#!/usr/bin/env bash
# Ошибки на пробе выпуска — по программам (kernel/src/swap.rs, errors_bad) в
# QEMU с пробой 20 с (FEATURES=short-trial): app и near за входной точкой.
#   - near отдаёт 500 и ходит на запрещённый адрес и до, и после подмены —
#     выпуск v2, который чинит app, подтверждается сам;
#   - один клиент на пробе v2 долбит путь, на котором app всегда отвечает 500:
#     сама программа исправна, и выпуск он не откатывает;
#   - v3: app начинает отдавать 500 — назад к v2, в причине имя app;
#   - v4: near ходит на новый запрещённый адрес — проба ждёт
#     release confirm, в причине имя near;
#   - v5, near падает: с --hold проба не откатывается, ждёт владельца;
#   - v6, near падает по-прежнему: выпуск не отменяется и без --hold —
#     захваченная программа не срывает исправление (аудит 2026-12-21, П-6);
#   - v7: стала падать app — назад к v6, в причине имя app.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip swap-errors: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
source tools/env.sh
source tools/qemu-server.sh

work=out/test-swap-errors
keys=$work/ssh
secrets=$work/secrets
rm -rf "$work"
mkdir -p "$keys" "$secrets/release"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
ssh-keygen -q -t ed25519 -N "" -C release -f "$work/release"
cp "$work/release.pub" "$secrets/release/ed25519.pub"
truncate -s 160M "$work/data.img"
truncate -s 400M "$work/releases.img"
app() { # app ВЕРСИЯ → каталог
    local d=$work/app-$1
    mkdir -p "$d"
    cat >"$d/app.js" <<EOF
Bun.serve({ port: Number(process.env.PORT), fetch: (r) => new Response("$1", { status: "$1" === "v3" || r.url.endsWith("/bad") ? 500 : 200 }) });
if ("$1" === "v7") setTimeout(() => process.exit(1), 10000);
EOF
    cat >"$d/near.js" <<EOF
const to = "$1" === "v4" ? "10.6.6.6" : "10.5.5.5";
Bun.serve({
  port: Number(process.env.PORT),
  fetch: async () => {
    await Bun.connect({ hostname: to, port: 443, socket: { data() {} } }).catch(() => {});
    return new Response("near $1", { status: 500 });
  },
});
if ("$1" >= "v5") setTimeout(() => process.exit(1), 10000);
EOF
    echo "$d"
}
cat >"$work/m.toml" <<EOF
volume = true
gateway_rate_per_ip = 1000000
gateway_burst_per_ip = 2000000

[program.app]
command = ["/bin/bun", "/app/app.js"]
profile = "bun"
port = 3000

[program.near]
command = ["/bin/bun", "/app/near.js"]
profile = "bun"
port = 3010
outbound = ["10.0.2.2:1"]
EOF
{ read -r base; read -r layer; } < <(tools/rootfs-layers.sh "$rootfs" "$(app v1)")
export ROOTFS=$layer BASE=$base SECRETS=$secrets MANIFEST=$work/m.toml MEMORY=2G CPU=max SMP=2 TIMEOUT=1500 \
    APP_PORT=3000 TLS_PORT=3010 DATA_DISK=$work/data.img RELEASE_DISK=$work/releases.img FEATURES=short-trial
start_server swap-errors
load=
trap 'rm -rf "$keys"; kill $load $qemu 2>/dev/null || true; wait $load $qemu 2>/dev/null || true' EXIT
app_url=http://127.0.0.1:$((HOST_PORT + 2))
near_url=http://127.0.0.1:$((HOST_PORT + 3))
console() {
    timeout 300 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
get() { curl --silent --max-time 10 "$1" || true; }
wait_get() {
    for ((i = 0; i < 300; i++)); do
        [[ $(get "$1") == "$2" ]] && return 0
        sleep 1
    done
    fail "$1: «$(get "$1")» вместо «$2»: $(grep -a 'swap:\|boot:' "$log" | tail -4)"
}
wait_lines() { # сколько строк, что
    for ((i = 0; i < 300; i++)); do
        (($(grep -ac "$2" "$log") >= $1)) && return 0
        sleep 1
    done
    fail "нет строки «$2»: $(grep -a 'swap:\|boot:' "$log" | tail -5)"
}
deploy() { # deploy ВЕРСИЯ [ключи wsos deploy]
    local out v=$1
    shift
    out=$(WSOS_SSH_KEY=$keys/client WSOS_SSH_PORT=$((HOST_PORT + 1)) WSOS_SSH_INSECURE=1 WSOS_RELEASE_KEY=$work/release \
        tools/wsos deploy wsos@127.0.0.1 --untested --manifest "$work/m.toml" --base "$base" --app "$(app "$v")" --live "$@" 2>&1) || fail "deploy $v: $out"
    grep -q "release [0-9a-f]* is live" <<<"$out" || fail "deploy $v: $out"
}
wait_get "$app_url/" v1
wait_get "$near_url/" "near v1"
(
    while :; do
        curl --silent --max-time 10 --output /dev/null --output /dev/null "$app_url/" "$near_url/" || true
        sleep 0.1
    done
) &
load=$!
sleep 20

deploy v2
for ((k = 0; k < 150; k++)); do
    curl --silent --max-time 10 --output /dev/null "$app_url/bad" || true
done
wait_lines 1 "WARNING: app: .*only a few clients got them and GET / works"
for ((i = 0; i < 120; i++)); do
    grep -q trial <<<"$(console release)" || break
    sleep 1
done
((i < 120)) || fail "проба v2 не подтверждена: $(grep -a 'swap:\|boot:' "$log" | tail -4)"
log_lacks "WARNING: back to generation\|trial release not confirmed" || fail "near откатила или задержала выпуск: $(grep -a 'swap:\|boot:' "$log" | tail -4)"
[[ $(get "$app_url/") == v2 ]] || fail "v2 не отвечает"
echo "ok   near отдаёт 500 и раньше, и теперь — выпуск подтверждён"

deploy v3
wait_lines 1 "WARNING: back to generation [0-9]* (app: [0-9]* of [0-9]* responses since the switch are errors"
wait_get "$app_url/" v2
echo "ok   app начала отдавать 500 — назад, причина с именем app"

sleep 5
deploy v4
wait_lines 1 "trial release not confirmed automatically: near: 0 system calls outside the profile and [0-9]* outbound"
log_lacks "not confirmed automatically:.*app:" || fail "app в нарушениях пробы"
console release confirm >/dev/null || fail "release confirm"
[[ $(get "$app_url/") == v4 ]] || fail "v4 не отвечает"
echo "ok   новый запрещённый адрес у near — проба ждёт release confirm"

reverts() { grep -ac "WARNING: back to generation" "$log" || true; }
before=$(reverts)
deploy v5 --hold
grep -q "trial held" <<<"$(console release)" || fail "release не показывает --hold: $(console release)"
wait_lines 1 "WARNING: trial release \(not confirmed automatically\|held, not reverted\).*--hold"
sleep 40
(($(reverts) == before)) || fail "проба с --hold откатилась: $(grep -a 'swap:\|boot:' "$log" | tail -4)"
wait_get "$app_url/" v5
console release confirm >/dev/null || fail "release confirm v5"
grep -q "trial held" <<<"$(console release)" && fail "--hold остался после подтверждения"
echo "ok   near падает, проба с --hold — ждёт владельца, а не откатывается"

deploy v6
wait_lines 1 "trial release not confirmed automatically: near: .*it was crashing before the trial too"
sleep 15
(($(reverts) == before)) || fail "near сорвала выпуск: $(grep -a 'swap:\|boot:' "$log" | tail -4)"
wait_get "$app_url/" v6
console release confirm >/dev/null || fail "release confirm v6"
echo "ok   near падала и до подмены — выпуск не отменён"

# Подмена застаёт near в паузе перед перезапуском: прежнее поколение её не
# запускает, иначе откат без перезагрузки был бы невозможен.
paused=$(grep -ac "near: exited with code 1, restarting in 32000 ms" "$log" || true)
wait_lines $((paused + 1)) "near: exited with code 1, restarting in 32000 ms"
deploy v7
wait_lines 1 "near: not started again (release replaced)"
echo "ok   near ждала перезапуска во время подмены — прежний выпуск её не запустил"
wait_lines $((before + 1)) "WARNING: back to generation"
wait_get "$app_url/" v6
grep -q "app: " <<<"$(grep -a "WARNING: back to generation" "$log" | tail -1)" || fail "в причине нет app: $(grep -a 'WARNING: back' "$log" | tail -1)"
echo "ok   стала падать app — назад"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
true
