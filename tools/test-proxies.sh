#!/usr/bin/env bash
# Доверенный балансировщик перед машиной (RESILIENCE Т3,
# manifests/proxies.toml): хост QEMU 10.0.2.2 в trusted_proxies, сборка без
# доверенного шлюза (WSOS_TRUST_GATEWAY=0).
#   - X-Forwarded-For от балансировщика: программа видит правый адрес не из
#     trusted_proxies (подделка клиента слева отбрасывается), одну строку;
#     X-Forwarded-Proto: https доходит как https;
#   - PROXY v1 в начале соединения: адрес клиента — из него, для всех
#     запросов соединения;
#   - решение ban на адрес клиента — 403 только его запросам, а сам
#     балансировщик решениям и лимитам не подлежит;
#   - лимит запросов на адрес — по клиенту: исчерпавший получает 429,
#     соседний клиент за тем же балансировщиком — 200;
#   - простой keep-alive (RESILIENCE Т2, gateway_keepalive_s = 40 в
#     манифесте): второй запрос через 30 с простоя идёт в то же соединение,
#     а через 40 с соединение закрыто; заголовок, начатый и не законченный,
#     по-прежнему закрывается через 5 с.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip proxies: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
keys=out/test-proxies-ssh
rm -rf "$keys"
mkdir -p "$keys"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
source tools/qemu-server.sh
export ROOTFS=$rootfs MANIFEST=manifests/proxies.toml MEMORY=2G CPU=max TIMEOUT=300 APP_PORT=3000 WSOS_TRUST_GATEWAY=0
start_server proxies
trap 'rm -rf "$keys"; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
app_port=$((HOST_PORT + 2))
console() {
    timeout 120 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
for ((i = 0; i < 180; i++)); do
    grep -aq "app\[[0-9]*\]: load app listening" "$log" && break
    sleep 1
done
((i < 180)) || fail "программа не запустилась"
# Запросы балансировщика: PROXY (или без него), запросы с полями, ответы.
lb() {
    python3 -I - "$app_port" "$@" <<'PY'
import json, socket, sys
port = int(sys.argv[1])
proxy, reqs = sys.argv[2], sys.argv[3:]
s = socket.create_connection(("127.0.0.1", port), timeout=20)
if proxy:
    s.sendall(f"PROXY TCP4 {proxy} 10.0.2.15 40000 3000\r\n".encode())
out = []
for extra in reqs:
    if extra.startswith("sleep "):
        import time
        time.sleep(float(extra[6:]))
        continue
    fields = "".join(f"{f}\r\n" for f in extra.split("|") if f)
    s.sendall(f"GET /headers HTTP/1.1\r\nHost: wsos.test\r\n{fields}\r\n".encode())
    f = s.makefile("rb")
    first = f.readline()
    if not first:
        out.append("closed")
        break
    status = int(first.split()[1])
    length = 0
    while (line := f.readline().strip()):
        k, _, v = line.decode().partition(":")
        if k.lower() == "content-length":
            length = int(v)
    body = f.read(length)
    if status == 200:
        h = json.loads(body)
        out.append(f"{h.get('x-forwarded-for')} {h.get('x-forwarded-proto')}")
    else:
        out.append(str(status))
        break
print("\n".join(out))
PY
}
expect() {
    local got
    got=$(lb "${@:2}") || fail "соединение балансировщика: ${*:2}"
    [[ $got == "$1" ]] || fail "ожидалось «$1», получено «$got» (${*:2})"
}
expect "10.0.2.2 http" "" ""
expect "203.0.113.5 http" "" "X-Forwarded-For: 6.6.6.6, 203.0.113.5"
expect "203.0.113.5 https" "" "X-Forwarded-For: 203.0.113.5|X-Forwarded-For: 10.0.2.2|X-Forwarded-Proto: https"
echo "ok   proxies: X-Forwarded-For от балансировщика — правый адрес не из trusted_proxies, подделка слева отброшена"
# Мусор левее клиента пишет сам клиент — не мешает; мусор правее клиента
# (среди балансировщиков) — 400, а не адрес балансировщика (аудит
# 2026-12-14, п. 1.2).
expect "203.0.113.5 http" "" "X-Forwarded-For: garbage, , 203.0.113.5"
expect "400" "" "X-Forwarded-For: 203.0.113.5, junk"
echo "ok   proxies: мусор в X-Forwarded-For левее клиента не мешает, правее — 400"
expect $'198.51.100.9 http\n198.51.100.9 http' 198.51.100.9 "" ""
# Адрес и схему назвал PROXY: поля клиента их не меняют (п. 1.3).
expect "198.51.100.9 http" 198.51.100.9 "X-Forwarded-For: 127.0.0.1|X-Forwarded-Proto: https"
echo "ok   proxies: PROXY v1 в начале соединения — адрес клиента для всех его запросов, X-Forwarded-* клиента не перекрывают его"

# Сигнал приложения login-failed учитывается только для адреса, с которого
# были запросы (аудит 2026-12-14, п. 2.4): 10 сигналов о клиенте за
# балансировщиком — мягкое решение, о чужом адресе — ничего.
expect "198.51.100.40 http" "" "X-Forwarded-For: 198.51.100.40"
for ip in 198.51.100.40 198.51.100.41; do
    for i in $(seq 10); do
        curl --silent --fail --max-time 10 "http://127.0.0.1:$app_port/bans?cmd=login-failed%20$ip" >/dev/null ||
            fail "login-failed $ip $i"
    done
done
bans=$(curl --silent --fail --max-time 10 "http://127.0.0.1:$app_port/bans")
grep -q "^ban 198.51.100.40 soft [0-9]* login-failed$" <<<"$bans" || fail "нет мягкого решения клиенту после 10 сигналов: $bans"
grep -q "198.51.100.41" <<<"$bans" && fail "решение по адресу без запросов: $bans"
echo "ok   proxies: login-failed от приложения — решение клиенту с запросами, адрес без запросов не тронут"
out=$(console ban 203.0.113.5 60 hard 2>&1) || fail "ban: $out"
expect "403" "" "X-Forwarded-For: 203.0.113.5"
expect "203.0.113.6 http" "" "X-Forwarded-For: 203.0.113.6"
expect "10.0.2.2 http" "" ""
out=$(console ban 10.0.2.2 60 hard 2>&1) && fail "решение на балансировщик принято: $out"
echo "ok   proxies: ban клиента — 403 только ему; балансировщик решениям не подлежит ($out)"
reqs=()
for ((i = 0; i < 200; i++)); do reqs+=("X-Forwarded-For: 203.0.113.7"); done
got=$(lb "" "${reqs[@]}" | tail -1)
[[ $got == 429 ]] || fail "200 запросов одного клиента без 429: последний «$got»"
expect "203.0.113.8 http" "" "X-Forwarded-For: 203.0.113.8"
expect "10.0.2.2 http" "" ""
echo "ok   proxies: лимит запросов — по клиенту за балансировщиком: 429 исчерпавшему, соседу 200"
expect $'10.0.2.2 http\n10.0.2.2 http' "" "" "sleep 30" ""
python3 -I - "$app_port" <<'PY' || fail "простой keep-alive"
import socket, sys, time
port = int(sys.argv[1])
s = socket.create_connection(("127.0.0.1", port), timeout=60)
s.sendall(b"GET /headers HTTP/1.1\r\nHost: wsos.test\r\n\r\n")
time.sleep(1)
s.recv(65536)
t0 = time.monotonic()
s.settimeout(60)
assert s.recv(1) == b"", "соединение не закрыто"
idle = time.monotonic() - t0
assert 38 <= idle <= 45, f"простой {idle:.1f} с, ожидалось около 40"
# Начатый заголовок — 5 с, а не простой keep-alive.
s = socket.create_connection(("127.0.0.1", port), timeout=60)
s.sendall(b"GET /headers HTTP/1.1\r\nHost: wsos.test\r\n\r\nGET /head")
time.sleep(1)
s.recv(65536)
t0 = time.monotonic()
while s.recv(65536):
    pass
slow = time.monotonic() - t0
assert slow <= 8, f"недописанный заголовок жил {slow:.1f} с"
print(f"ok   proxies: простой keep-alive — второй запрос через 30 с в то же соединение, закрыто через {idle:.0f} с; недописанный заголовок — через {slow:.0f} с")
PY
grep -q "EXCEPTION\|panic" "$log" && fail "ошибка в логе ядра"
exit 0
