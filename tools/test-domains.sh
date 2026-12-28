#!/usr/bin/env bash
# Домены во входной точке (этап 14, kernel/src/domains.rs, manifests/domains.toml)
# в QEMU: два приложения (userland/js/load.js с APP_NAME) за разными именами
# на порту 80 и через терминатор TLS на Rust:
#   - сервер по Host: shop.test и blog.test — свои программы, неизвестное
#     имя — 421; программы снаружи не слушают (только порт 80); по HTTPS
#     Host другого сервера, чем SNI (PROXY v2 от терминатора), — 421;
#   - ssl_redirect (HTTP → 301 https://…), return 308 с $request_uri у
#     old.test и *.old.test, return 410 у точного location;
#   - add_header от server и замена списка в location;
#   - security_headers: HSTS только по HTTPS, свой заголовок не заменяется;
#   - allow/deny у location, в том числе путь в обход (%61dmin, /.//admin);
#   - limit_req (rate=1r/m burst=2 nodelay) и limit_conn = 1 — 429 (RESILIENCE Т4);
#   - client_max_body_size: Content-Length и chunked сверх 1 КиБ — 413;
#   - сертификаты по серверам (секреты tls/shop/, tls/blog/): выбор по SNI,
#     общий сертификат — серверу без своего и неизвестному имени; tls set
#     blog с консоли — терминатор перечитал набор по SIGHUP, соединение с
#     shop не оборвалось; сертификат, не покрывающий server_name, отклонён.
# Лимиты на адрес проверяются без доверия шлюзу NAT (WSOS_TRUST_GATEWAY=0).
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip domains: нет $BUN"; exit 0; }
tls_bin=$(tools/tls-rs.sh) || { (($? == 3)) || { echo "FAIL domains: userland/tls-rs не собирается"; exit 1; }; echo "skip domains: зависимости tls-rs не в кэше cargo"; exit 0; }
rootfs=$(BUN=$BUN TLS_BIN=$tls_bin ROOTFS=${WSOS_TARGET_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/target}/rootfs-tls tools/bun-rootfs.sh)
export HOST_PORT=${HOST_PORT:-18280}
source tools/qemu-server.sh

secrets=out/test-domains-secrets
keys=out/test-domains-ssh
certs=out/test-domains-certs
rm -rf "$secrets" "$keys" "$certs"
mkdir -p "$secrets/tls/shop" "$secrets/tls/blog" "$keys" "$certs"
cert() { # cert CN SAN ФАЙЛ — самоподписанный P-256
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=$1" \
        -addext "subjectAltName=$2" -keyout "$3.key" -out "$3.pem" 2>/dev/null
}
# Общий — на все имена (запасной), у shop и blog — свои.
cert common.test "DNS:shop.test,DNS:www.shop.test,DNS:blog.test,DNS:old.test,DNS:*.old.test,DNS:blog.shop.test" "$certs/common"
cert shop-cert "DNS:shop.test,DNS:www.shop.test" "$certs/shop"
cert blog-cert "DNS:blog.test" "$certs/blog"
cert blog-renewed "DNS:blog.test" "$certs/blog2"
cert stranger "DNS:other.test" "$certs/stranger"
cp "$certs/common.pem" "$secrets/tls/cert.pem"
cp "$certs/common.key" "$secrets/tls/key.pem"
cp "$certs/shop.pem" "$secrets/tls/shop/cert.pem"
cp "$certs/shop.key" "$secrets/tls/shop/key.pem"
cp "$certs/blog.pem" "$secrets/tls/blog/cert.pem"
cp "$certs/blog.key" "$secrets/tls/blog/key.pem"
cat "$certs/common.pem" "$certs/shop.pem" "$certs/blog.pem" "$certs/blog2.pem" >"$certs/ca.pem"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
trap 'rm -rf "$secrets" "$keys"; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
console() {
    timeout 200 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client" wsos@127.0.0.1 "$@"
}

export ROOTFS=$rootfs SECRETS=$secrets MANIFEST=manifests/domains.toml MEMORY=2G CPU=max TIMEOUT=300 \
    APP_PORT=80 TLS_PORT=443 WSOS_TRUST_GATEWAY=0
start_server domains
http_port=$((HOST_PORT + 2))
tls_port=$((HOST_PORT + 3))
for ((i = 0; i < 120; i++)); do
    curl --silent --fail --max-time 5 -H "Host: blog.test" "http://127.0.0.1:$http_port/whoami" >/dev/null 2>&1 && break
    sleep 1
done
((i < 120)) || fail "blog не отвечает: $(grep -a 'apps:' "$log" | tail -4)"
# У shop по HTTP только 301, а к закрытому порту входная точка отвечает 502.
log_has "listening on port 3000 " || fail "shop не слушает порт: $(grep -a 'apps:' "$log" | tail -4)"
log_has "gateway: port 80: .*servers shop, old, blog" || fail "входная точка не на порту 80"
log_lacks "gateway: port 3000" || fail "порт программы открыт снаружи"

python3 -I - 127.0.0.1 "$http_port" "$tls_port" "$certs/ca.pem" <<'PY' || fail "проверки доменов"
import json, socket, ssl, sys, threading
host, http_port, tls_port, cafile = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
failed = []

def raw(data, name="shop.test", tls=False):
    s = socket.create_connection((host, tls_port if tls else http_port), timeout=20)
    if tls:
        ctx = ssl.create_default_context(cafile=cafile)
        s = ctx.wrap_socket(s, server_hostname=name)
    s.sendall(data)
    out = b""
    while chunk := s.recv(65536):
        out += chunk
    s.close()
    head, _, body = out.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    headers = {}
    for l in lines[1:]:
        k, _, v = l.partition(":")
        headers.setdefault(k.strip().lower(), []).append(v.strip())
    return int(lines[0].split()[1]), headers, body

def get(path, name="shop.test", tls=False, extra=b""):
    req = b"GET %s HTTP/1.1\r\nHost: %s\r\n%sConnection: close\r\n\r\n" % (path.encode(), name.encode(), extra)
    return raw(req, name, tls)

def check(what, cond):
    print(("ok   " if cond else "FAIL ") + what)
    if not cond:
        failed.append(what)

st, h, _ = get("/a?b=1")
check("http shop.test → 301 https", st == 301 and h.get("location") == ["https://shop.test/a?b=1"])
st, h, body = get("/whoami", tls=True)
check("https shop.test → shop, X-Site", st == 200 and json.loads(body)["app"] == "shop" and h.get("x-site") == ["shop"])
check("security_headers по https", h.get("strict-transport-security") == ["max-age=31536000"]
      and h.get("x-content-type-options") == ["nosniff"] and h.get("referrer-policy") == ["strict-origin-when-cross-origin"])
_, h, _ = get("/safe/x", "blog.test")
check("security_headers по http — без HSTS", h.get("x-content-type-options") == ["nosniff"] and "strict-transport-security" not in h)
_, h, _ = get("/whoami", "blog.test", tls=True)
check("без security_headers — ничего", "strict-transport-security" not in h and "x-content-type-options" not in h)
st, h, body = get("/whoami", "www.shop.test", tls=True)
check("https www.shop.test → shop", st == 200 and json.loads(body)["app"] == "shop")
st, h, body = get("/whoami", "blog.test")
check("http blog.test → blog без X-Site", st == 200 and json.loads(body)["app"] == "blog" and "x-site" not in h)
st, h, body = get("/whoami", "blog.test", tls=True)
check("https blog.test → blog", st == 200 and json.loads(body)["app"] == "blog")
# blog.shop.test — поддомен shop.test с другой программой.
_, h, _ = get("/site-headers", tls=True)
check("HSTS программы shop — без поддоменов, Clear-Site-Data снят",
      h.get("strict-transport-security") == ["max-age=600"] and "clear-site-data" not in h)
_, h, _ = get("/site-headers", "blog.shop.test")
check("Clear-Site-Data программы blog снят", "strict-transport-security" in h and "clear-site-data" not in h)
st, _, _ = get("/whoami", "blog.shop.test", tls=True)
check(f"ssl_certificate = off по https → 421: {st}", st == 421)
st, _, _ = get("/", "unknown.test")
check("неизвестное имя → 421", st == 421)
# SNI из PROXY v2: соединение для shop не ходит к blog.
st, _, _ = raw(b"GET /whoami HTTP/1.1\r\nHost: blog.test\r\nConnection: close\r\n\r\n", "shop.test", True)
check("SNI shop.test, Host blog.test → 421", st == 421)
st, _, body = raw(b"GET /whoami HTTP/1.1\r\nHost: WWW.Shop.test:443\r\nConnection: close\r\n\r\n", "shop.test", True)
check("SNI shop.test, Host WWW.Shop.test:443 (тот же сервер) → shop", st == 200 and json.loads(body)["app"] == "shop")
st, h, _ = get("/x/y?z=1", "old.test")
check("old.test → 308 на shop.test с $request_uri", st == 308 and h.get("location") == ["https://shop.test/x/y?z=1"])
st, h, _ = get("/", "a.b.old.test", tls=False)
check("*.old.test → 308", st == 308 and h.get("location") == ["https://shop.test/"])
st, h, _ = get("/gone", tls=True)
check("= /gone → 410 с X-Site и HSTS", st == 410 and h.get("x-site") == ["shop"] and "strict-transport-security" in h)
st, _, _ = get("/gone/x", tls=True)
check("/gone/x — не точное совпадение", st != 410)
for path in ["/admin/x", "/%61dmin/x", "/.//admin/x", "/./admin/x"]:
    st, _, _ = get(path, tls=True)
    check(f"{path} → 403", st == 403)
# `//shop/admin/x` для `new URL(url, base)` — `/admin/x`: до программы не доходит.
st, h, _ = get("//shop/admin/x?q", tls=True)
check(f"//shop/admin/x → 308 с одним /: {st} {h.get('location')}", st == 308 and h.get("location") == ["/shop/admin/x?q"])
# `..` и `#` — 400: путь программы разошёлся бы с путём location (аудит
# 2026-12-16, H4 и H5).
for path in ["/y/../admin/x", "/admin/x/..%2f..%2fopen/whoami", "/admin#x", "/%2fshop/admin/x", "//\\evil.test/x"]:
    st, _, _ = get(path, tls=True)
    check(f"{path} → 400", st == 400)
st, _, _ = get("/open/whoami", tls=True)
check("/open/ разрешён сети 10.0.0.0/8", st != 403)
# limit_req: rate=1r/m burst=2 nodelay — три запроса, четвёртый — 429 (Т4).
codes = [get("/limited", tls=True)[0] for _ in range(4)]
check(f"limit_req: {codes}", codes[:3].count(429) == 0 and codes[3] == 429)
# limit_conn = 1: пока идёт долгий запрос, второй — 429.
slow = {}
t = threading.Thread(target=lambda: slow.setdefault("st", get("/work?ms=3000", tls=True)[0]))
t.start()
import time
time.sleep(1)
st, _, _ = get("/work?ms=10", tls=True)
t.join()
check(f"limit_conn: второй {st}, первый {slow.get('st')}", st == 429 and slow.get("st") == 200)
# client_max_body_size = 1k у /echo.
def post(n, chunked=False):
    body = b"x" * n
    if chunked:
        req = b"POST /echo HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n%x\r\n%s\r\n0\r\n\r\n" % (n, body)
    else:
        req = b"POST /echo HTTP/1.1\r\nHost: shop.test\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (n, body)
    return raw(req, tls=True)
st, h, _ = post(500)
check("тело 500 Б → 200, X-Echo вместо X-Site", st == 200 and h.get("x-echo") == ["small"] and "x-site" not in h)
check("Referrer-Policy из add_header один", h.get("referrer-policy") == ["no-referrer"])
check("тело 2000 Б → 413", post(2000)[0] == 413)
check("chunked 2000 Б → 413", post(2000, chunked=True)[0] == 413)
sys.exit(1 if failed else 0)
PY
for name in gw_domain_unknown scan_host gw_domain_forbidden gw_domain_limited; do
    (($(metric $name) > 0)) || fail "метрика $name = 0"
done
echo "ok   domains: неизвестных $(metric gw_domain_unknown), запрещённых $(metric gw_domain_forbidden), ограниченных $(metric gw_domain_limited)"

# Свод запросов: домен и программа — из манифеста, а не из Host.
seen=$(sleep 3 | console trace watch 1 --json | head -1) || fail "trace watch: $seen"
python3 -I tools/console-schema.py trace-watch <<<"$seen" || fail "trace watch не по схеме: $seen"
python3 -I - "$seen" <<'PY' || fail "домены в своде: $seen"
import json, sys
paths = json.loads(sys.argv[1])["paths"]
seen = {(p["domain"], p["program"], p["path"]) for p in paths}
for want in [("shop.test", "shop", "/whoami"), ("blog.test", "blog", "/whoami"), ("old.test", "", "/x/y"), ("", "", "(refused)")]:
    assert want in seen, want
assert {p["domain"] for p in paths} <= {"shop.test", "blog.test", "old.test", "blog.shop.test", ""}, seen
PY
echo "ok   trace watch: запросы — с доменом и программой"

# Сертификаты по серверам: выбор по SNI и смена одного без обрыва других.
cn() { # cn ИМЯ — CN сертификата, который терминатор отдаёт для SNI ИМЯ
    openssl s_client -connect "127.0.0.1:$tls_port" -servername "$1" </dev/null 2>/dev/null |
        openssl x509 -noout -subject -nameopt multiline | awk -F' = ' '/commonName/ { print $2 }'
}
for pair in shop.test=shop-cert www.shop.test=shop-cert blog.test=blog-cert old.test=common.test a.old.test=common.test unknown.test=common.test; do
    got=$(cn "${pair%%=*}")
    [[ $got == "${pair#*=}" ]] || fail "SNI ${pair%%=*}: сертификат $got, ожидался ${pair#*=}"
done
echo "ok   SNI: shop и blog — свои сертификаты, old и неизвестное имя — общий"
out=$(console tls </dev/null) || fail "tls: $out"
grep -q "^shop (shop.test www.shop.test)" <<<"$out" && grep -q "^blog (blog.test)" <<<"$out" || fail "tls: $out"

# Долгое соединение с shop переживает смену сертификата blog.
python3 -I - 127.0.0.1 "$tls_port" "$certs/ca.pem" "$certs" <<'PY' &
import socket, ssl, sys, time
host, port, cafile, certs = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
ctx = ssl.create_default_context(cafile=cafile)
s = ctx.wrap_socket(socket.create_connection((host, port), timeout=60), server_hostname="shop.test")
def req():
    s.sendall(b"GET /whoami HTTP/1.1\r\nHost: shop.test\r\n\r\n")
    data = b""
    while b"\r\n\r\n" not in data:
        data += s.recv(4096)
    head, _, body = data.partition(b"\r\n\r\n")
    n = int([l.split(b":")[1] for l in head.split(b"\r\n") if l.lower().startswith(b"content-length")][0])
    while len(body) < n:
        body += s.recv(4096)
    return head.split()[1]
assert req() == b"200"
open(certs + "/keepalive.ready", "w").close()
for _ in range(600):
    try:
        open(certs + "/keepalive.go").close()
        break
    except OSError:
        time.sleep(0.1)
assert req() == b"200"
open(certs + "/keepalive.ok", "w").close()
PY
keeper=$!
for ((i = 0; i < 100; i++)); do [[ -e $certs/keepalive.ready ]] && break; sleep 0.1; done
out=$(cat "$certs/stranger.pem" "$certs/stranger.key" | console tls set blog) && fail "сертификат на чужое имя принят: $out"
grep -q "does not cover server_name of blog: blog.test" <<<"$out" || fail "нет причины отказа: $out"
out=$(cat "$certs/blog2.pem" "$certs/blog2.key" | console tls set nosuch) && fail "tls set несуществующему серверу: $out"
out=$(cat "$certs/blog2.pem" "$certs/blog2.key" | console tls set blog) || fail "tls set blog: $out"
grep -q "TLS handshake checked: the terminator serves this certificate" <<<"$out" || fail "tls set blog: $out"
[[ $(cn blog.test) == blog-renewed ]] || fail "blog.test после tls set: $(cn blog.test)"
[[ $(cn shop.test) == shop-cert ]] || fail "shop.test после tls set blog: $(cn shop.test)"
touch "$certs/keepalive.go"
wait $keeper && [[ -e $certs/keepalive.ok ]] || fail "соединение с shop оборвалось при смене сертификата blog"
out=$(cat "$certs/shop.pem" "$certs/blog.key" | console tls set shop) && fail "ключ не от сертификата принят: $out"
grep -q "the private key does not belong to the certificate" <<<"$out" || fail "нет причины отказа: $out"
[[ $(cn shop.test) == shop-cert ]] || fail "shop.test после отказа: $(cn shop.test)"
echo "ok   tls set blog: новый сертификат по SNI, shop не тронут и соединение с ним живо; чужое имя и чужой ключ отклонены"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
echo "ok   domains: сертификаты по серверам"
