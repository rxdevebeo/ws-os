#!/usr/bin/env bash
# wsos prometheus в QEMU: две машины, один мост.
#   - /targets называет обе, счётчики каждой — текстом, который разберёт
#     Prometheus (строгий разбор ниже; есть promtool — и им);
#   - на сервер — один вход, сколько бы раз Prometheus ни спрашивал;
#   - машина пропала — опрос с ошибкой, а не старые числа; вторая отвечает;
#     машина вернулась — мост соединяется сам.
set -euo pipefail
cd "$(dirname "$0")/.."
keys=out/prometheus-test
rm -rf "$keys"
mkdir -p "$keys"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
source tools/qemu-server.sh
export WSOS_SSH_DIR=$keys TIMEOUT=300
base=$HOST_PORT port=$((HOST_PORT + 40))
bridge="" first="" second=""
cleanup() { kill $bridge $first $second 2>/dev/null || true; }
at() { # at N — порты N-й машины
    export HOST_PORT=$((base + ($1 - 1) * 10))
    url=http://127.0.0.1:$HOST_PORT
}
at 1
start_server prometheus-1
first=$qemu
trap cleanup EXIT
cp out/test-prometheus-1.img out/test-prometheus-2.img
at 2
start_server prometheus-2 out/test-prometheus-2.img
second=$qemu
trap cleanup EXIT
for n in 1 2; do echo "[127.0.0.1]:$((base + (n - 1) * 10 + 1)) $(cut -d' ' -f1,2 "$keys/host_ed25519.pub")"; done >"$keys/known_hosts"

test_name=prometheus log=out/test-prometheus.log
WSOS_SSH_KEY=$PWD/$keys/client WSOS_KNOWN_HOSTS=$PWD/$keys/known_hosts tools/wsos prometheus --port "$port" --interval 2 \
    "ssh://wsos@127.0.0.1:$((base + 1))" "ssh://wsos@127.0.0.1:$((base + 11))" >"$log" 2>&1 &
bridge=$!
scrape() { curl -s -o "$keys/answer" -w '%{http_code}' --max-time 10 "http://127.0.0.1:$port/metrics/$1" || true; }
wait_code() { # wait_code N КОД СЕКУНД
    local i code
    for ((i = 0; i < $3; i++)); do
        code=$(scrape "$1")
        [[ $code != "$2" ]] || return 0
        kill -0 "$bridge" 2>/dev/null || fail "мост завершился: $(tail -3 "$log")"
        sleep 1
    done
    fail "/metrics/$1: код $code вместо $2: $(head -c 300 "$keys/answer")"
}
wait_code 1 200 300
wait_code 2 200 60

curl -sf --max-time 10 "http://127.0.0.1:$port/targets" >"$keys/targets" || fail "/targets"
python3 -I - "$keys/targets" "$keys/answer" "$base" "$port" <<'PY' || fail "формат"
import json, re, sys
targets, answer, base, port = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
got = json.load(open(targets))
assert [t["targets"] for t in got] == [[f"127.0.0.1:{port}"]] * 2, got
assert [t["labels"]["instance"] for t in got] == [f"127.0.0.1:{base + 1}", f"127.0.0.1:{base + 11}"], got
assert [t["labels"]["__metrics_path__"] for t in got] == ["/metrics/1", "/metrics/2"], got
text = open(answer, encoding="utf-8").read()
assert text.endswith("\n")
label = r'[a-zA-Z_]\w*="(?:[^"\\\n]|\\["\\n])*"'
row = re.compile(rf"([a-zA-Z_:][\w:]*)(\{{{label}(?:,{label})*\}})? (\S+)", re.A)
seen, done, last = set(), set(), None
for line in text.splitlines():
    m = row.fullmatch(line)
    assert m, line
    float(m[3])
    assert (m[1], m[2]) not in seen, f"дважды: {line}"
    seen.add((m[1], m[2]))
    if m[1] != last:
        assert m[1] not in done, f"счётчик разорван: {line}"
        done.add(m[1])
        last = m[1]
names = {n for n, _ in seen}
assert {"ssh_logins", "user_pages", "conn_accepted"} <= names, sorted(names)[:20]
print(f"ok   счётчики двух машин: {len(seen)} серий, {len(names)} имён, разбор строгий")
PY
if command -v promtool >/dev/null; then
    promtool check metrics <"$keys/answer" >/dev/null 2>"$keys/lint" || [[ $? == 3 ]] || fail "promtool: $(head -3 "$keys/lint")"
fi

for ((i = 0; i < 40; i++)); do [[ $(scrape 1) == 200 ]] || fail "опрос $i"; done
sleep 3
[[ $(scrape 1) == 200 ]] || fail "опрос"
[[ $(awk '$1 == "ssh_logins" { print $2 }' "$keys/answer") == 1 ]] || fail "входов на сервер: $(grep ssh_logins "$keys/answer")"
[[ $(curl -s -o /dev/null -w '%{http_code}' -H 'Host: evil.example' "http://127.0.0.1:$port/targets") == 403 ]] || fail "чужое имя в Host принято"
[[ $(scrape 3) == 404 && $(scrape 0) == 404 ]] || fail "лишний номер сервера"
echo "ok   сорок опросов — один вход на сервер"

kill -9 "$second"
wait "$second" 2>/dev/null || true
wait_code 2 503 60
wait_code 1 200 5
echo "ok   вторая машина пропала: ошибка вместо старых чисел, первая отвечает"
at 2
start_server prometheus-2 out/test-prometheus-2.img
second=$qemu
trap cleanup EXIT
test_name=prometheus log=out/test-prometheus.log
wait_code 2 200 200
echo "ok   вторая машина вернулась: мост соединился сам"
