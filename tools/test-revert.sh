#!/usr/bin/env bash
# Откат подмены на ходу без перезагрузки (этап 15, kernel/src/swap.rs,
# swap::revert) в QEMU. Проверка — по ответам приложения и выводу консоли,
# не по логу: под TCG без KVM ядро теряет строки лога при нагрузке.
#   - release rollback во время пробы подменённого выпуска: снова отвечает
#     прежняя версия, машина не перезагружалась, проба отменена;
#   - выпуск, который отвечает 500: доля 5xx с переключения выше порога —
#     откат сам, за секунды, не дожидаясь конца пробы (5 минут);
#   - сборка с пробой 20 с (FEATURES=short-trial): выпуск, который падает
#     после старта, откатывается к прежнему поколению сам, без перезагрузки;
#   - подтверждённый выпуск (release confirm) остаётся, rollback к нему не
#     возвращает без перезагрузки (прежнего поколения уже нет).
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip revert: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
source tools/env.sh
source tools/qemu-server.sh

work=out/test-revert
keys=$work/ssh
secrets=$work/secrets
rm -rf "$work" out/test-revert.log.boot*
mkdir -p "$keys" "$secrets/release" "$secrets/audit"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
python3 -c 'import secrets; print(secrets.token_hex(32))' >"$secrets/audit/key"
ssh-keygen -q -t ed25519 -N "" -C release -f "$work/release"
cp "$work/release.pub" "$secrets/release/ed25519.pub"
truncate -s 160M "$work/data.img"
truncate -s 400M "$work/releases.img"
# Без KVM (TCG) машина в разы медленнее: сроки ожидания длиннее.
slow=1
[[ ${WSOS_QEMU_ACCEL:-auto} != tcg && -w /dev/kvm ]] || slow=8

# Версия — в коде слоя приложения; "crash" падает через 3 с после старта.
app() { # app ВЕРСИЯ → каталог
    local d=$work/app-$1
    mkdir -p "$d"
    cat >"$d/live.js" <<EOF
const VERSION = "$1";
Bun.serve({ port: Number(process.env.PORT ?? 3000), fetch: () => new Response(VERSION, { status: VERSION === "err500" ? 500 : 200 }) });
console.log("listening: " + VERSION);
if (VERSION === "crash") setTimeout(() => process.exit(1), 3000);
EOF
    echo "$d"
}
cat >"$work/m.toml" <<EOF
volume = true
audit = true

[program.app]
command = ["/bin/bun", "/app/live.js"]
profile = "bun"
port = 3000
stop_timeout_s = 5
EOF
{ read -r base; read -r layer; } < <(tools/rootfs-layers.sh "$rootfs" "$(app v1)")

export ROOTFS=$layer BASE=$base SECRETS=$secrets MANIFEST=$work/m.toml MEMORY=2G CPU=max TIMEOUT=$((900 * slow)) APP_PORT=3000 \
    DATA_DISK=$work/data.img RELEASE_DISK=$work/releases.img
trap 'rm -rf "$keys"; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
app_url=http://127.0.0.1:$((HOST_PORT + 2))
ssh_opts=(-F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
    -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client")
console() { timeout $((120 * slow)) ssh "${ssh_opts[@]}" wsos@127.0.0.1 "$@" </dev/null; }
deploy() { # deploy ВЕРСИЯ [ключи wsos deploy]
    local v=$1
    shift
    WSOS_SSH_KEY=$keys/client WSOS_SSH_PORT=$((HOST_PORT + 1)) WSOS_SSH_INSECURE=1 WSOS_RELEASE_KEY=$work/release \
        tools/wsos deploy wsos@127.0.0.1 --untested --manifest "$work/m.toml" --base "$base" --app "$(app "$v")" "$@" 2>&1
}
get() { curl --silent --fail --max-time 10 "$app_url/"; }
any() { curl --silent --max-time 10 "$app_url/"; }
# Время работы ядра в секундах (uptime консоли): растёт — перезагрузки не было.
uptime_s() { console uptime | awk '{ split($2, t, ":"); print $1 * 86400 + t[1] * 3600 + t[2] * 60 + t[3] }'; }
wait_version() { # wait_version ВЕРСИЯ СЕКУНДЫ
    for ((i = 0; i < $2 * slow; i++)); do
        [[ $(get || true) == "$1" ]] && return 0
        sleep 1
    done
    return 1
}
boot() {
    if [[ -n ${qemu:-} ]]; then
        kill $qemu 2>/dev/null || true
        wait $qemu 2>/dev/null || true
        cp "$log" "$log.boot$n"
    fi
    n=$((${n:-0} + 1))
    start_server revert
    wait_version "$1" 120 || fail "после загрузки не $1: $(get || true)"
}

boot v1
out=$(deploy v2 --live) || fail "v2: $out"
grep -q "release [0-9a-f]* is live" <<<"$out" || fail "deploy --live v2: $out"
[[ $(get) == v2 ]] || fail "v2 не отвечает: $(get || true)"
up=$(uptime_s)
out=$(console release rollback) || fail "release rollback: $out"
grep -q "back to the previous release without a reboot" <<<"$out" || fail "release rollback: $out"
for i in 1 2 3; do
    [[ $(get) == v1 ]] || fail "после отката ответ не v1: $(get || true)"
done
(($(uptime_s) >= up)) || fail "машина перезагрузилась при откате"
out=$(console release) || fail "release"
grep -q "trial" <<<"$out" && fail "откаченный выпуск остался на пробе: $out"
echo "ok   release rollback во время пробы: v1 снова в работе без перезагрузки"

# Ответы 500 сразу после переключения: откат по доле 5xx, не через 5 минут.
out=$(deploy err500 --live) || fail "err500: $out"
up=$(uptime_s)
for i in $(seq 30); do any >/dev/null || true; done
wait_version v1 60 || fail "выпуск с 5xx не откачен: $(any || true)"
(($(uptime_s) >= up)) || fail "машина перезагрузилась при откате по 5xx"
(($(uptime_s) - up < 120 * slow)) || fail "откат по 5xx дольше пробы"
out=$(console release) || fail "release"
grep -q "trial" <<<"$out" && fail "откаченный выпуск остался на пробе: $out"
out=$(console metrics) || fail "metrics"
grep -Eq "^gw_responses_5xx [1-9]" <<<"$out" || fail "нет счётчика gw_responses_5xx: $(grep gw_responses <<<"$out")"
echo "ok   доля 5xx на пробе выше порога: назад к прежнему поколению за секунды, без перезагрузки"

# Подтверждённый выпуск: прежнее поколение освобождено, rollback без
# перезагрузки не возвращает (только пробу прежнего слота).
out=$(deploy v3 --live) || fail "v3: $out"
[[ $(get) == v3 ]] || fail "v3 не отвечает: $(get || true)"
out=$(console release confirm) || fail "release confirm: $out"
out=$(console release rollback) || true
grep -q "without a reboot" <<<"$out" && fail "rollback подтверждённого выпуска без перезагрузки: $out"
[[ $(get) == v3 ]] || fail "после rollback подтверждённого — не v3: $(get || true)"
console release cancel >/dev/null 2>&1 || true
echo "ok   подтверждённый выпуск: прежнее поколение освобождено, откат — только через слот"

# Проба 20 с: падающий выпуск откатывается сам.
export FEATURES=short-trial
boot v3
sleep $((25 * slow))
out=$(deploy crash --live) || fail "crash: $out"
up=$(uptime_s)
wait_version v3 $((90)) || fail "нездоровая проба не откачена: $(get || true)"
for i in 1 2 3; do
    [[ $(get) == v3 ]] || fail "после автоотката ответ не v3: $(get || true)"
done
(($(uptime_s) >= up)) || fail "автооткат перезагрузил машину"
out=$(console release) || fail "release"
grep -q "trial" <<<"$out" && fail "откаченный выпуск остался на пробе: $out"
echo "ok   нездоровая проба (падает после старта): назад к прежнему поколению без перезагрузки"

log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
cat "$log".boot* "$log" >"$work/all.log"
grep -aq "EXCEPTION\|panicked" "$work/all.log" && fail "ошибка в логе ядра"
echo "ok   revert"
