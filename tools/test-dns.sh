#!/usr/bin/env bash
# DNS только для согласованных имён в QEMU (manifests/dns.toml,
# wsos_manifest::dns::plain_question, Policy::may_ask):
#   - имя из outbound разрешают musl (libc) и c-ares в Bun и резолвер Go
#     (Caddy 2.11.9 — обратный прокси по имени);
#   - имя вне правил — отказ, до сервера DNS вопрос не доходит;
#   - датаграмма, которая не обычный вопрос (TXT, хвост, не DNS), — отказ;
#     журнал и user_dns_denied;
#   - ответ длиннее датаграммы: резолверы повторяют вопрос по TCP, адреса из
#     него пускают соединение по имени; чужое имя, не вопрос и часть вопроса
#     по TCP — отказ;
#   - вопросов больше запаса на минуту — отказ;
#   - dns:* — любые имена.
# Свой DNS на порту 53 — в отдельном пространстве имён сети и монтирования.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/log.sh
export HOST_PORT=${HOST_PORT:-19780} FIRMWARE=${FIRMWARE:-bios}
# Рабочее ядро: с отладочным в эмуляции Go не укладывается в 3 с на длинном ответе.
export PROFILE=${PROFILE:-release}
work=$PWD/out/test-dns
log=$work/serial.log
if [[ ${1:-} != inside ]]; then
    unshare -Urnm true 2>/dev/null || { echo "skip dns: нет пространств имён пользователя"; exit 0; }
    BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
    [[ -x $BUN ]] || { echo "skip dns: нет $BUN"; exit 0; }
    source tools/env.sh
    rm -rf "$work"
    mkdir -p "$work"
    rootfs=$(BUN=$BUN tools/go-rootfs.sh)
    OUT="$work/wsos.img" ROOTFS="$rootfs" MANIFEST=manifests/dns.toml WSOS_TEST_ROUTES=1 WSOS_TRUST_GATEWAY=1 \
        tools/build.sh >"$work/build.log" 2>&1 || { tail -30 "$work/build.log" >&2; exit 1; }
    exec unshare -Urnm "$0" inside
fi
vm='' net=''
trap 'kill -9 $vm $net 2>/dev/null || true; wait $vm $net 2>/dev/null || true' EXIT
fail() {
    echo "FAIL dns: $*, лог: $log" >&2
    exit 1
}
ip link set lo up
echo "nameserver 127.0.0.1" >"$work/resolv.conf"
mount --bind "$work/resolv.conf" /etc/resolv.conf
python3 -I - "$work/hits" <<'PY' &
import http.server, socket, struct, sys, threading
hits = open(sys.argv[1], "w", buffering=1)
A = {"api.test": ["10.0.2.2"], "other.test": ["10.0.2.9"]}
A["big.test"] = ["10.0.2.2"] + [f"203.0.113.{i}" for i in range(1, 100)]
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"from upstream\n")
    def log_message(self, *a):
        pass
threading.Thread(target=http.server.ThreadingHTTPServer(("127.0.0.1", 18131), H).serve_forever).start()
def answer(q, how, limit):
    try:
        at, labels = 12, []
        while q[at]:
            labels.append(q[at + 1 : at + 1 + q[at]].decode())
            at += 1 + q[at]
        name, kind = ".".join(labels).lower(), struct.unpack(">H", q[at + 1 : at + 3])[0]
    except (IndexError, UnicodeDecodeError, struct.error):
        hits.write("bad\n")
        return None
    hits.write(f"{name} {kind}{how}\n")
    rrs = [b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(a) for a in A.get(name, []) if kind == 1]
    flags = 0x8180 | (0 if name in A else 3)
    if at + 5 + 16 * len(rrs) > limit:  # TC: целый ответ — по TCP
        flags, rrs = flags | 0x200, []
    return q[:2] + struct.pack(">HHHHH", flags, 1, len(rrs), 0, 0) + q[12 : at + 5] + b"".join(rrs)
def tcp():
    t = socket.create_server(("127.0.0.1", 53))
    while True:
        c = t.accept()[0]
        c.settimeout(5)
        try:
            f = c.makefile("rb")
            while len(size := f.read(2)) == 2:
                r = answer(f.read(struct.unpack(">H", size)[0]), " tcp", 65535)
                if r is None:
                    break
                # Кусками: ядро собирает ответ из чтений программы.
                data = struct.pack(">H", len(r)) + r
                c.sendall(data[:700])
                c.sendall(data[700:])
        except OSError:
            pass
        c.close()
threading.Thread(target=tcp).start()
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 53))
while True:
    q, peer = s.recvfrom(2048)
    r = answer(q, "", 1232)
    if r:
        s.sendto(r, peer)
PY
net=$!
MACHINE=q35 MEMORY=2G CPU=max APP_PORT=3000 TLS_PORT=3100 IMG="$work/wsos.img" DISK= RELEASE_DISK= DATA_DISK= \
    tools/qemu.sh </dev/null >"$log" 2>&1 &
vm=$!
app=http://127.0.0.1:$((HOST_PORT + 2))
web=http://127.0.0.1:$((HOST_PORT + 3))
get() { curl --silent --max-time 90 "$1" || echo "curl $?"; }
metric() { curl --silent --max-time 5 "http://127.0.0.1:$HOST_PORT/metrics" | awk -v name="$1" '$1 == name { print $2 }'; }
wait_for() { # адрес, ответ
    for ((i = 0; i < 180; i++)); do
        [[ $(get "$1") == "$2" ]] && return 0
        kill -0 "$vm" 2>/dev/null || fail "QEMU завершился"
        sleep 1
    done
    fail "$1: $(get "$1") вместо «$2»"
}
wait_for "$app/" ready
for backend in libc c-ares system; do
    out=$(get "$app/lookup?name=api.test&backend=$backend")
    [[ $out == 10.0.2.2 ]] || fail "$backend: api.test: $out; $(grep -a 'DNS question\|plain DNS' "$log" | tail -2)"
done
wait_for "$web/" "from upstream"
echo "ok   имя из правил: Bun (musl, c-ares), Go (Caddy)"
for backend in libc c-ares system; do
    out=$(get "$app/lookup?name=big.test&backend=$backend" | wc -w)
    # musl отдаёт не больше 48 адресов.
    ((out >= 48)) || fail "$backend: big.test: адресов $out"
done
(($(grep -c '^big.test 1 tcp$' "$work/hits") >= 4)) || fail "вопросов о big.test по TCP: $(grep -c '^big.test 1 tcp$' "$work/hits")"
out=$(get "$app/get?url=http://big.test:18131/")
[[ $out == "from upstream" ]] || fail "big.test из ответа по TCP: $out"
echo "ok   длинный ответ: musl, c-ares и Go повторяют по TCP, адреса из него — по правилу"

for backend in libc c-ares; do
    began=$(date +%s%N)
    out=$(get "$app/lookup?name=secret.evil.test&backend=$backend")
    took=$((($(date +%s%N) - began) / 1000000))
    [[ $out != *.*.*.* ]] || fail "$backend: secret.evil.test: $out"
    # Ответ «имени нет» — от ядра и сразу: отказа в отправке musl не замечает.
    ((took < 2000)) || fail "$backend: отказ для secret.evil.test занял $took мс"
done
raw() { # что ждём, байты в hex
    local out
    out=$(get "$app/raw?hex=$2")
    [[ $out == "$1" ]] || fail "датаграмма $2: $out вместо $1"
}
api=0361706904746573740000
head=000701000001000000000000
raw ok "${head}${api}010001"
raw ok "${head}${api}100001"                                         # TXT: «таких записей нет», наружу не идёт
raw ok "${head}${api}010001736563726574"                             # хвост — тоже
raw ok "${head}06736563726574${api}010001"                           # secret.api.test: «нет такого имени»
raw ok "00070100000100000000000103${api:2}010001"                    # обещан OPT, его нет
raw EACCES 736563726574                                              # не DNS
tcp() { # что ждём, байты в hex
    local out
    out=$(get "$app/tcp?hex=$2")
    [[ $out == "$1" ]] || fail "TCP $2: $out вместо $1"
}
tcp ok "001a${head}${api}010001"
tcp EACCES "0022${head}06736563726574${api}010001"                   # secret.api.test
tcp EACCES "001a${head}${api}0100"                                   # часть вопроса
tcp EACCES "001a${head}${api}0100010022${head}06736563726574${api}010001" # второй — чужой
tcp EACCES 736563726574                                              # не DNS
# Годный вопрос, если первые два байта — номер; у потока это длина 255, и
# сервер ждал бы продолжения, которого никто не проверит.
tcp EACCES "00ff01000001000000000000${api}010001"
[[ $(metric user_dns_denied) -ge 12 ]] || fail "user_dns_denied $(metric user_dns_denied)"
log_has "DNS question about secret.evil.test: not a name in its outbound: refused" || fail "нет строки об отказе"
# Время (pool.ntp.org) спрашивает само ядро.
sleep 1
grep -qv '^\(api\|big\).test \(1\|28\|65\)\( tcp\)\?$\|^other.test \|^pool.ntp.org ' "$work/hits" && fail "до сервера дошло: $(grep -v '^api.test\|^big.test\|^other.test\|^pool.ntp.org' "$work/hits" | head -3)"
echo "ok   чужое имя, TXT, хвост — «нет» сразу, не DNS — отказ и по UDP, и по TCP, до сервера не доходят"

log_has "any: other.test 10.0.2.9" || fail "dns:*: $(grep -a 'any: ' "$log" | tail -1)"
echo "ok   dns:* — любые имена"

read -r ok no <<<"$(get "$app/flood?name=api.test&n=900")"
((ok >= 300 && ok <= 800 && no >= 100)) || fail "900 вопросов: отправлено $ok, отказано $no"
echo "ok   900 вопросов подряд: отправлено $ok, отказано $no"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
true
