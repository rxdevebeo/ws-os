#!/usr/bin/env bash
# Диагностика без оболочки в QEMU (kernel/src/netdiag.rs, отбор `log`):
#   - log --program, --since, --grep: только подходящие строки, N — их число;
#   - resolve: ответы A и AAAA, NXDOMAIN, молчащий сервер;
#   - connect и probe от имени программы: разрешено по адресу и по имени,
#     отказ без правила и без `dns` — в сеть ничего не уходит; имя, которое
#     ведёт на метаданные облака, не разрешено; отказ порта; чужой ответ не
#     доходит до терминала управляющими символами.
# Свой DNS на порту 53 — в отдельном пространстве имён сети и монтирования.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/log.sh
export HOST_PORT=${HOST_PORT:-19760} FIRMWARE=${FIRMWARE:-bios}
work=$PWD/out/test-diag
keys=$work/ssh
log=$work/serial.log
if [[ ${1:-} != inside ]]; then
    unshare -Urnm true 2>/dev/null || { echo "skip diag: нет пространств имён пользователя"; exit 0; }
    source tools/env.sh
    rm -rf "$work"
    mkdir -p "$keys" "$work/root/bin"
    ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
    ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
    cp "$keys/client.pub" "$keys/authorized_keys"
    gcc -Wall -Wextra -Werror -static -O2 userland/c/log-fixture.c -o "$work/root/bin/log-fixture"
    WSOS_SSH_DIR="$keys" OUT="$work/wsos.img" ROOTFS="$work/root" MANIFEST=manifests/diag.toml \
        tools/build.sh >"$work/build.log" 2>&1 || { tail -30 "$work/build.log" >&2; exit 1; }
    exec unshare -Urnm "$0" inside
fi

vm=
net=
cleanup() {
    kill -9 $vm $net 2>/dev/null || true
    wait $vm $net 2>/dev/null || true
    rm -rf "$keys"
}
trap cleanup EXIT
fail() {
    echo "FAIL diag: $*, лог: $log" >&2
    exit 1
}
ip link set lo up
echo "nameserver 127.0.0.1" >"$work/resolv.conf"
mount --bind "$work/resolv.conf" /etc/resolv.conf
python3 -I - "$work/hits" <<'PY' &
import http.server, socket, struct, sys, threading
hits = open(sys.argv[1], "w", buffering=1)
A = {"api.test": "10.0.2.2", "meta.test": "169.254.169.254", "other.test": "10.0.2.2"}
def dns():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 53))
    while True:
        q, peer = s.recvfrom(512)
        at, labels = 12, []
        while q[at]:
            labels.append(q[at + 1 : at + 1 + q[at]].decode())
            at += 1 + q[at]
        name, kind = ".".join(labels), struct.unpack(">H", q[at + 1 : at + 3])[0]
        hits.write(f"dns {name} {kind}\n")
        if name == "silent.test":
            continue
        rr = b""
        if name in A and kind == 1:
            rr = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(A[name])
        code = 0 if name in A else 3
        s.sendto(q[:2] + struct.pack(">HHHHH", 0x8180 | code, 1, bool(rr), 0, 0) + q[12 : at + 5] + rr, peer)
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        hits.write(f"http {self.server.server_port} {self.path} {self.headers['Host']}\n")
        self.send_response(503)
        self.send_header("X-Evil", "a\x1b[2Jb")
        self.end_headers()
        self.wfile.write(b"body\n")
    def log_message(self, *a):
        pass
for port in (18130, 18131, 18133):
    threading.Thread(target=http.server.ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever).start()
dns()
PY
net=$!
MACHINE=q35 MEMORY=256M APP_PORT=3000 IMG="$work/wsos.img" DISK= RELEASE_DISK= DATA_DISK= \
    tools/qemu.sh </dev/null >"$log" 2>&1 &
vm=$!
for ((i = 0; i < 600; i++)); do
    grep -aq 'log app listening' "$log" && break
    kill -0 "$vm" 2>/dev/null || fail "QEMU завершился"
    sleep .2
done
((i < 600)) || fail "программа не запустилась"
console() {
    timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes \
        -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
# expect КОД(0|1) ТЕКСТ КОМАНДА — вывод содержит текст, код выхода такой
expect() {
    local code=0 out
    out=$(console "$3") || code=1
    [[ $code == "$1" ]] || fail "$3: код $code: $out"
    grep -qF -- "$2" <<<"$out" || fail "$3: нет «$2»: $out"
}
hits() { grep -c "$1" "$work/hits" || true; }

# Лог.
say() { curl -sf --max-time 60 -o /dev/null "http://127.0.0.1:$((HOST_PORT + 2))/out" -d "$1" || fail "/out"; }
for n in 1 2 3; do say "Needle number $n"; say "hay $n"; done
sleep 1
[[ $(console "log --program app --grep needle number" | grep -c 'Needle number') == 3 ]] || fail "log --grep"
out=$(console "log 2 --program app --grep needle")
[[ $(wc -l <<<"$out") == 2 && $out == *"number 2"*"number 3"* ]] || fail "log 2 --grep: $out"
[[ -z $(console "log --program client") ]] || fail "чужие строки у client"
[[ $(console "log --since 1h" | wc -l) -gt 40 ]] || fail "log --since 1h короче лога"
sleep 3
[[ -z $(console "log --since 1s --grep needle") ]] || fail "log --since 1s"
console "log --since 1x" >/dev/null && fail "log --since 1x принят"
(timeout 8 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 \
    "log -f --grep needle" </dev/null >"$work/follow" || true) &
follow=$!
sleep 3
say "hay 4"
say "needle 4"
wait "$follow"
grep -q 'needle 4' "$work/follow" && ! grep -q 'hay' "$work/follow" || fail "log -f --grep: $(cat "$work/follow")"
echo "ok   log --program, --since, --grep, -f"

# DNS.
expect 0 "10.0.2.2 (ttl 60)" "resolve API.test."
expect 0 "AAAA no records" "resolve api.test"
expect 0 "NXDOMAIN" "resolve nothing.test"
expect 0 "no answer" "resolve silent.test"
expect 1 "not a host name" "resolve a..b"
echo "ok   resolve"

# Соединение от имени программы.
expect 0 "rule     10.0.2.2:18130" "connect client 10.0.2.2:18130"
expect 0 "rule     api.test:18131" "connect client api.test:18131"
expect 1 "connection refused" "connect client 10.0.2.2:18132"
expect 1 "no program or job" "connect nobody 10.0.2.2:18130"
expect 0 "profile unrestricted" "connect app 10.0.2.2:18133"
expect 1 "an address of this machine" "connect app 127.0.0.1:3000"
expect 0 "only the TCP connection" "probe client https://10.0.2.2:18130/"
before=$(hits .)
expect 1 "gets EACCES" "connect client 10.0.2.2:18133"
expect 1 "gets EACCES" "probe client http://10.0.2.2:18131/by-address"
expect 1 "may not ask DNS" "connect nodns api.test:18131"
expect 1 "may not ask DNS about other.test" "connect client other.test:18131"
[[ $(hits .) == "$before" ]] || fail "отказ, но запрос ушёл: $(tail -3 "$work/hits")"
expect 1 "169.254.169.254:80: not allowed" "connect client meta.test:80"
# Правило о подсети не ведёт на её широковещательный адрес.
expect 1 "connection refused" "connect client 10.0.2.2:18140"
expect 1 "10.0.2.255:18140: not allowed" "connect client 10.0.2.255:18140"
echo "ok   connect: по адресу, по имени; отказы без соединения"

out=$(console "probe client http://api.test:18131/health?x=1#frag")
grep -q 'HTTP/1.0 503' <<<"$out" || fail "probe: $out"
grep -qF 'X-Evil: a?[2Jb' <<<"$out" || fail "управляющие символы: $out"
grep -q 'body' <<<"$out" && fail "probe показал тело: $out"
[[ $(hits '^http 18131 /health?x=1 api.test:18131$') == 1 ]] || fail "запрос: $(cat "$work/hits")"
echo "ok   probe: $(grep -m1 answer <<<"$out")"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
true
