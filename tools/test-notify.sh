#!/usr/bin/env bash
# Алерты ядра и отправка лога шлюзом wsos-out (docs/technical/EGRESS.md,
# kernel/src/notify.rs, kernel/src/user/usage.rs) в QEMU; приёмник HTTPS — на
# хосте (tools/notify-mock.py):
#   1. падение программы приходит вебхуком; весь лог — сборщику, NDJSON;
#      адрес вебхука в лог не попадает; /run/wsos/log чужой программе не виден;
#   2. 80% бюджета — предупреждение и вебхук, метрика budget_used_pct;
#   3. приёмник лежит — программы работают, после его возврата доходит всё, а
#      при потоке больше кольца потеря сосчитана и видна в логе приёмника;
#   4. второй приёмник лога — TCP и logfmt; адрес вебхука меняется с консоли без
#      перезапуска, повтор алерта приходит на новый с числом;
#   5. три обрыва питания — режим восстановления: программ нет, оповещение есть.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/log.sh
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip notify: нет $BUN"; exit 0; }
python3 -c "import cryptography" 2>/dev/null || { echo "skip notify: нет python3-cryptography"; exit 0; }
tls_bin=$(tools/tls-rs.sh) || { (($? == 3)) || { echo "FAIL notify: userland/tls-rs не собирается"; exit 1; }; echo "skip notify: зависимости tls-rs не в кэше cargo"; exit 0; }
source tools/env.sh
mkdir -p out
work=$(mktemp -d out/test-notify.XXXXXX)
keys=$(mktemp -d)
export HOST_PORT=${HOST_PORT:-18380} FIRMWARE=${FIRMWARE:-bios}
MOCK_PORT=$((HOST_PORT + 50))
free_port "$MOCK_PORT" $((MOCK_PORT + 1))
manifest_ports manifests/out-alerts.toml 18391 "$MOCK_PORT" 18392 $((MOCK_PORT + 1)) >"$work/out-alerts.toml"
mock=$work/mock
vm=
mock_pid=
log=
stop() {
    [[ -n $vm ]] || return 0
    kill -9 "$vm" 2>/dev/null || true
    wait "$vm" 2>/dev/null || true
    vm=
}
cleanup() {
    stop
    [[ -z $mock_pid ]] || kill "$mock_pid" 2>/dev/null || true
    rm -f "${keys:?}"/{host_ed25519,client}{,.pub} "${keys:?}/authorized_keys"
    rmdir "${keys:?}"
}
trap cleanup EXIT
fail() {
    echo "FAIL notify: $*, лог: $log, приёмник: $mock" >&2
    exit 1
}
mkdir -p "$mock" "$work/config/ssh" "$work/config/program/out"
log_key=collector-$RANDOM
echo "Bearer $log_key" >"$mock/auth"
python3 -I tools/notify-mock.py "$MOCK_PORT" "$mock" 2>"$mock/errors" &
mock_pid=$!
for ((i = 0; i < 50; i++)); do
    [[ -s $mock/ca.pem ]] && break
    sleep .2
done
[[ -s $mock/ca.pem ]] || fail "приёмник не запустился: $(cat "$mock/errors")"
for key in host_ed25519 client; do ssh-keygen -q -t ed25519 -N '' -f "$keys/$key"; done
cp "$keys/client.pub" "$keys/authorized_keys"
python3 -I tools/ssh-keys.py host-seed "$keys/host_ed25519" >"$work/config/ssh/host_ed25519"
token=hidden-$RANDOM$RANDOM
echo "https://10.0.2.2:$MOCK_PORT/hook/$token" >"$work/config/program/out/hook_url"
cp "$mock/ca.pem" "$work/config/program/out/ca"
echo "$log_key" >"$work/config/program/out/log_key"
rootfs=$(ROOTFS=$work/root BUN=$BUN TLS_BIN=$tls_bin tools/bun-rootfs.sh)
[[ -x $rootfs/bin/wsos-out ]] || fail "нет /bin/wsos-out в rootfs"
cat >"$rootfs/app/out.toml" <<EOF
[channel.alerts]
to = "secret:hook_url"
from = "kernel"
overflow = "merge"
per_hour = 100
repeat = "3m"

[channel.logs]
to = "https://10.0.2.2:$MOCK_PORT/logs"
from = "log"
overflow = "merge"
secret = "log_key"

[channel.syslog]
to = "tcp://10.0.2.2:$((MOCK_PORT + 1))"
from = "log"
overflow = "merge"
format = "logfmt"
EOF
WSOS_SSH_DIR="$keys" OUT="$work/wsos.img" ROOTFS="$rootfs" WSOS_RESTART=1 \
    MANIFEST=$work/out-alerts.toml SECRETS="$work/config" tools/build.sh >"$work/build.log" 2>&1 ||
    { tail -30 "$work/build.log" >&2; exit 1; }
truncate -s 256M "$work/data.img"

wait_for() { # wait_for СЕКУНД КОМАНДА…
    for ((w = 0; w < $1 * 2; w++)); do
        "${@:2}" >/dev/null 2>&1 && return 0
        sleep .5
    done
    return 1
}
in_log() { grep -aq "$1" "$log"; }
hooked() { grep -q "$1" "$mock/hooks"; }
shipped() { grep -q "$1" "$mock/logs"; }
boot() { # boot ИМЯ СТРОКА
    log=$work/$1.log
    MACHINE=q35 MEMORY=2G CPU=max APP_PORT=3000 IMG="$work/wsos.img" DISK= RELEASE_DISK= \
        DATA_DISK="$work/data.img" tools/qemu.sh </dev/null >"$log" 2>&1 &
    vm=$!
    wait_for 120 in_log "$2" || fail "нет строки «$2»"
}
console() {
    timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes \
        -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
app() { curl -s --max-time 60 "http://127.0.0.1:$((HOST_PORT + 2))$1"; }
value() { console metrics | awk -v n="$1" '$1 == n { print $2 }'; }
lost() { (($(value notify_lost_bytes) > 0)); }
batched() { (($(value notify_batches) > 0)); }
up() { [[ $(app /) == ok ]]; }

boot first 'wsos-out: channels: alerts, logs, syslog'
wait_for 60 up || fail "программа не отвечает"
app /exit >/dev/null || true
wait_for 60 hooked 'app: exited with code 1' || fail "падение не пришло вебхуком"
python3 -I - "$mock" "$token" <<'PY' || fail "содержимое вебхука или лога"
import json, sys
out, token = sys.argv[1:]
hooks = [json.loads(l) for l in open(f"{out}/hooks", encoding="utf-8")]
assert all(h["path"] == f"/hook/{token}" for h in hooks)
for h in (h["body"] for h in hooks):
    assert h["host"] == "test-vm" and h["text"] == h["content"], h
    assert h["text"].startswith("WS-OS test-vm\n"), h
    assert all(e is None or e["level"] in ("warning", "error") for e in h["events"]), h
logs = [json.loads(l) for l in open(f"{out}/logs", encoding="utf-8")]
assert len(logs) > 40, len(logs)
for r in logs:
    assert {"host", "time", "level", "subsystem", "msg"} <= r.keys(), r
    assert r["subsystem"] != "metrics", r
assert not any(token in r["msg"] for r in logs)
PY
log_lacks "$token" || fail "адрес вебхука в логе"
wait_for 60 up || fail "программа не поднялась"
(($(value notify_lost_bytes) == 0)) || fail "потеря на ровном месте"
# Шлюз сообщает ядру об отправленном на следующем тике, а не вместе с вебхуком.
wait_for 30 batched || fail "ядро не знает об отправленном"
echo "ok   падение программы — вебхуком по HTTPS, лог — сборщику ($(wc -l <"$mock/logs") записей)"

# Дескрипторы (fds = 64): программа сама держит 52 открытых файла 20 с.
# Не соединениями: их число через шлюз задают кеш (одинаковые GET
# объединяются) и адаптивный предел одновременных запросов, а под TCG он
# ниже 52.
app "/fds?n=52&ms=20000" >/dev/null || fail "программа не открыла файлы"
wait_for 20 in_log 'WARNING: app\[[0-9]*\]: fds at' || fail "нет предупреждения о бюджете: $(console ps)"
grep -qE '^budget_used_pct\{program="app",pid="[0-9]+",budget="fds"\} (8|9|10)[0-9]' <<<"$(console metrics)" || fail "метрика бюджета"
wait_for 60 hooked 'fds at' || fail "бюджет не пришёл вебхуком"
echo "ok   бюджет на 80%: $(grep -ao 'fds at.*' "$log" | head -1)"

touch "$mock/down"
app /nope >/dev/null
app /exit >/dev/null || true
wait_for 60 in_log 'wsos-out: logs: not delivered: HTTP 503' || fail "неудача не видна в логе"
wait_for 60 up || fail "без приёмника программа не работает"
console journal >/dev/null
before=$(console log 3 --json | tail -1)
rm "$mock/down"
wait_for 120 shipped "$(python3 -I -c 'import json,sys; print(json.loads(sys.argv[1])["time"])' "$before")" ||
    fail "после возврата приёмника лог не дошёл"
(($(value notify_lost_bytes) == 0)) || fail "потеря при коротком простое"
touch "$mock/down"
# Больше, чем помнит ядро (512 КиБ, RING_SIZE), по 36 КБ за раз.
for ((i = 0; i < 18; i++)); do # быстрее ядро подавит строки программы
    app "/spam?from=$i&n=12" >/dev/null
    sleep 4.2
done
rm "$mock/down"
wait_for 330 shipped 'bytes of the log were lost here' || fail "потеря не видна в логе приёмника"
wait_for 20 lost || fail "потеря не сосчитана"
echo "ok   приёмник лежал: недолго — дошло всё, долго — потеряно $(value notify_lost_bytes) байт, и это видно"

wait_for 60 grep -q 'wsos-out: channels: ' "$mock/tcp" || fail "лог не пришёл по TCP"
grep -vqE '^host="test-vm" time=[^ ]+Z level=(info|warning|error) subsystem=[^ ]+ msg=|^host="test-vm" level=warning subsystem=out msg=' "$mock/tcp" && fail "logfmt: $(head -3 "$mock/tcp")"
timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 \
    secret set out hook_url <<<"https://10.0.2.2:$MOCK_PORT/hook/moved" >/dev/null || fail "адрес не сменён"
wait_for 60 up || fail "программа не поднялась"
app /exit >/dev/null || true
wait_for 260 hooked '"/hook/moved".*app: exited with code 1.*more since the last message' ||
    fail "повтор не пришёл на новый адрес"
echo "ok   второй приёмник: TCP, logfmt, $(wc -l <"$mock/tcp") записей; адрес вебхука сменён с консоли"

for n in 1 2 3; do
    stop
    grep -c . "$mock/hooks" >"$work/hooks.before"
    if ((n < 3)); then boot "cut$n" 'log app listening'; sleep 8; else boot "cut$n" 'recovery mode: '; fi
done
wait_for 90 hooked 'recovery mode: ' || fail "о режиме восстановления никто не узнал"
in_log 'app\[[0-9]*\]: ' && fail "в режиме восстановления запущена программа"
echo "ok   режим восстановления: программы стоят, оповещение пришло"
console boot clear >/dev/null
wait_for 60 up || fail "после boot clear программа не запущена"
grep -a 'out: exited with code' "$work"/*.log && fail "шлюз падал"
(($(grep -ac 'wsos-out: channels: ' "$log") == 1)) || fail "шлюз запущен дважды"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
no_panic "$work"/*.log || fail "ошибка в логе ядра"
true
