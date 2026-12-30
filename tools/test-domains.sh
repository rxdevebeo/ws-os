#!/usr/bin/env bash
# Домены во входной точке (этап 14, kernel/src/domains.rs, manifests/domains.toml)
# в QEMU: два приложения (userland/js/load.js с APP_NAME) за разными именами
# на порту 80 и через терминатор TLS на Rust:
#   - сервер по Host: shop.test и blog.test — свои программы, неизвестное
#     имя — 421; программы снаружи не слушают (только порт 80); по HTTPS
#     Host другого сервера, чем SNI (PROXY v2 от терминатора), — 421;
#   - ssl_redirect (HTTP → 308 https://…), return 308 с $request_uri у
#     old.test и *.old.test, return 410 у точного location;
#   - add_header от server и замена списка в location;
#   - security_headers: HSTS только по HTTPS, свой заголовок не заменяется;
#   - csrf_protection: POST чужой страницы и соседа по домену — 403, своя
#     страница и вебхук проходят;
#   - session_cookies: программа ставит sid, браузер получает __Host-sid;
#     подсунутая sid до программы не доходит, по HTTP — никакая;
#   - auth_request: без входа и с поддельным Remote-User запрос до программы
#     не доходит, сбой программы входа доступ не открывает;
#   - stale_on_error: при ошибке и падении программы аноним видит последнюю
#     страницу, а посетитель с cookie — ни чужой, ни своей копии;
#   - request_buffer: медленное тело приложение получает сразу целиком;
#   - login_failed = 401: десять неверных паролей — мягкое решение по адресу,
#     а страница входа без пароля и верный пароль не считаются;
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
cert common.test "DNS:shop.test,DNS:www.shop.test,DNS:blog.test,DNS:old.test,DNS:*.old.test,DNS:blog.shop.test,DNS:vault.test" "$certs/common"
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
# У shop по HTTP только 308, а к закрытому порту входная точка отвечает 502.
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
check("http shop.test → 308 https", st == 308 and h.get("location") == ["https://shop.test/a?b=1"])
st, h, _ = raw(b"POST /form HTTP/1.1\r\nHost: shop.test\r\nContent-Length: 3\r\nConnection: close\r\n\r\na=1")
check("POST на http shop.test → 308: метод сохранится", st == 308 and h.get("location") == ["https://shop.test/form"])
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
# session_cookies.
st, h, b = get("/session/a?set", "blog.test", tls=True, extra=b"Cookie: sid=evil; a=1; __Host-sid=good\r\n")
check(f"session_cookies: запрос {b}", (st, b) == (200, b"a=1; sid=good\n"))
check(f"session_cookies: ответ {h.get('set-cookie')}", h.get("set-cookie") == ["__Host-sid=new; SameSite=Lax; Path=/; Secure; HttpOnly"])
st, h, b = get("/session/b?set", "blog.test", extra=b"Cookie: sid=evil; a=1; __Host-sid=good\r\n")
check(f"session_cookies: по HTTP {b}", b == b"a=1\n" and "set-cookie" not in h)
# auth_request: blog спрашивает shop.
def closed(path, cookie=b"", method=b"GET", body=b"", extra=b""):
    fields = (b"Cookie: %s\r\n" % cookie if cookie else b"") + extra
    if body:
        fields += b"Content-Length: %d\r\n" % len(body)
    req = b"%s %s HTTP/1.1\r\nHost: blog.test\r\n%sConnection: close\r\n\r\n%s" % (method, path, fields, body)
    return raw(req, "blog.test", True)
st, h, b = closed(b"/closed/a?b=1", extra=b"Remote-User: root\r\n")
check(f"auth_request: без входа → 302: {st} {h.get('location')}", st == 302 and b"root" not in b
      and h.get("location") == ["/login?back=GET%20https%3A%2F%2Fblog.test%2Fclosed%2Fa%3Fb%3D1"])
for _ in range(3):
    st, h, b = closed(b"/closed/a", b"who=ann", extra=b"Remote-User: root\r\nremote_user: root\r\n")
check(f"auth_request: вошёл ann: {st} {b}", (st, b) == (200, b"GET ann 0\n") and h.get("set-cookie") == ["who=ann"])
st, _, b = closed(b"/closed/a", b"who=bob")
check(f"auth_request: ответ для ann не из кэша: {b}", b == b"GET bob 0\n")
st, _, b = closed(b"/closed/a", b"who=ann", b"POST", b"x" * 5000)
check(f"auth_request: тело дошло: {b}", b == b"POST ann 5000\n")
st, _, b = closed(b"/closed/a", b"who=broken")
check(f"auth_request: ошибка программы входа → 503: {st} {b}", (st, b) == (503, b"Login Check Failed\n"))
st, _, b = closed(b"/closed/open/a", extra=b"Remote-User: root\r\n")
check(f"auth_request: открытый путь без чужого имени: {st} {b}", (st, b) == (200, b"GET nobody 0\n"))
req = b"POST /closed/open/a HTTP/1.1\r\nHost: blog.test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\nRemote-User: root\r\n\r\n"
st, _, b = raw(req, "blog.test", True)
check(f"auth_request: имя в трейлере → 400: {st} {b}", st == 400)
# stale_on_error: общая страница, личная и ответы, которые хранить нельзя.
import time
def public(name, cookie=b"", extra=b""):
    return get(f"/public/{name}", "blog.test", extra=(b"Cookie: %s\r\n" % cookie if cookie else b"") + extra)
def plain(h, body):
    if "chunked" not in h.get("transfer-encoding", []):
        return body
    out = b""
    while body:
        size, _, body = body.partition(b"\r\n")
        out, body = out + body[:int(size, 16)], body[int(size, 16) + 2:]
    return out
pages = {}
for name in ("fixed", "stream", "private", "cookie", "strict"):
    st, h, b = public(name, b"who=ann")
    check(f"stale_on_error: {name} — личный ответ", plain(h, b) == b"hello ann\n")
    st, h, pages[name] = public(name)
    check(f"stale_on_error: {name} — ответ программы: {st}", st == 200 and b"page" in pages[name] and "x-cache" not in h)
get("/break?on=1", "blog.test")
for name in ("fixed", "stream"):
    st, h, b = public(name)
    want = pages[name] if name == "fixed" else plain({"transfer-encoding": ["chunked"]}, pages[name])
    check(f"stale_on_error: программа отвечает 500 — {name} из копии: {st} {h.get('x-cache')} {len(b)} Б",
          st == 200 and h.get("x-cache") == ["stale"] and plain(h, b) == want)
    for what, args in (("cookie", (b"who=bob",)), ("Authorization", (b"", b"Authorization: Basic eA==\r\n"))):
        st, _, b = public(name, *args)
        check(f"stale_on_error: {name} с {what} — ошибка, а не копия: {st}", st == 500)
time.sleep(1.2)  # срок strict
for name in ("private", "cookie", "strict"):
    check(f"stale_on_error: {name} не хранится", public(name)[0] == 500)
get("/break?on=0", "blog.test")
try:
    get("/exit", "blog.test")
except Exception:
    pass
seen = []
for _ in range(20):
    st, h, b = public("fixed")
    seen.append((st, h.get("x-cache")))
    time.sleep(0.1)
check(f"stale_on_error: программа упала и поднимается: {sorted(set(map(str, seen)))}",
      {st for st, _ in seen} == {200} and (200, ["stale"]) in seen)
for _ in range(60):
    if public("fixed", b"who=ann")[0] == 200:
        break
    time.sleep(0.5)
# request_buffer: клиент шлёт 300 КиБ две секунды.
def drip(path, size, extra=b""):
    s = socket.create_connection((host, http_port), timeout=30)
    s.sendall(b"POST %s HTTP/1.1\r\nHost: blog.test\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % (path, size))
    for i in range(10):
        s.sendall(bytes(size * (i + 1) // 10 - size * i // 10))
        time.sleep(0.2)
    out = b""
    while part := s.recv(65536):
        out += part
    got, waited = out.partition(b"\r\n\r\n")[2].split()
    return int(got), int(waited)
whole, streamed = drip(b"/upload/whole", 300 << 10), drip(b"/upload/stream", 300 << 10)
check(f"request_buffer: приложение ждало {whole[1]} мс вместо {streamed[1]}", whole[0] == streamed[0] == 300 << 10
      and whole[1] < 500 < 1000 < streamed[1])
big = drip(b"/upload/whole", 2 << 20)
check(f"request_buffer: тело больше буфера доходит: {big}", big[0] == 2 << 20)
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
# csrf_protection у /echo: на домене blog.test соседей нет.
def form(fields, path="/echo"):
    req = b"POST %s HTTP/1.1\r\nHost: blog.test\r\nContent-Length: 2\r\n%sConnection: close\r\n\r\nok" % (path.encode(), fields)
    return raw(req, "blog.test", True)
for what, fields, want in [
    ("cross-site", b"Origin: https://evil.test\r\nSec-Fetch-Site: cross-site\r\n", 403),
    ("Origin чужого сайта без Sec-Fetch-Site", b"Origin: https://evil.test\r\n", 403),
    ("Origin: null", b"Origin: null\r\n", 403),
    ("своя страница", b"Origin: https://blog.test\r\nSec-Fetch-Site: same-origin\r\n", 200),
    ("вебхук", b"", 200),
]:
    st, _, body = form(fields)
    check(f"csrf_protection: {what} → {want}: {st}", st == want and (want == 200 or b"Cross-Site" in body))
st, _, _ = form(b"Sec-Fetch-Site: cross-site\r\n", "/echo/x")
check(f"csrf_protection: путь под /echo: {st}", st == 403)
st, _, _ = form(b"Sec-Fetch-Site: cross-site\r\n", "/echo/saml")
check(f"csrf_protection: исключённый путь дошёл до программы: {st}", st != 403)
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
# Закрытый сайт: только с ключом из ssl_client_keys. Имя в рукопожатии и `Host`
# клиент выбирает сам, поэтому проверяются и по отдельности.
python3 -I - "$tls_port" "$http_port" "$certs/ca.pem" manifest/tests/fixtures <<'PY' || fail "закрытый сайт"
import socket, ssl, sys
tls_port, http_port, ca, fixtures = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]
bad = []
def ask(sni, host, pair=None, version=None, session=None, alpn=None):
    ctx = ssl.create_default_context(cafile=ca)
    if sni is None:
        ctx.check_hostname = False
    if pair:
        ctx.load_cert_chain(f"{fixtures}/{pair}-cert.pem", f"{fixtures}/{pair}-key.pem")
    if version:
        ctx.minimum_version = ctx.maximum_version = version
    try:
        with socket.create_connection(("127.0.0.1", tls_port), timeout=20) as raw:
            with ctx.wrap_socket(raw, server_hostname=sni) as s:
                s.sendall(f"GET /whoami HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
                data = b""
                while part := s.recv(65536):
                    data += part
                return int(data.split()[1]) if data else 0
    except (ssl.SSLError, ConnectionError):
        return 0
def check(what, got, want):
    print(("ok   " if got == want else "FAIL ") + f"{what}: {got}")
    if got != want:
        bad.append(what)
for v, name in ((ssl.TLSVersion.TLSv1_2, "TLS 1.2"), (ssl.TLSVersion.TLSv1_3, "TLS 1.3")):
    check(f"{name}: ключ из списка", ask("vault.test", "vault.test", "cn", v), 200)
    check(f"{name}: без сертификата — рукопожатия нет", ask("vault.test", "vault.test", None, v), 0)
    check(f"{name}: чужой ключ — рукопожатия нет", ask("vault.test", "vault.test", "tls", v), 0)
check("без SNI", ask(None, "vault.test", "cn"), 403)
check("SNI открытого сайта", ask("blog.test", "vault.test", "cn"), 421)
check("Host открытого сайта", ask("vault.test", "blog.test", "cn"), 421)
check("открытый сайт без сертификата", ask("blog.test", "blog.test"), 200)
with socket.create_connection(("127.0.0.1", http_port), timeout=20) as s:
    s.sendall(b"GET /whoami HTTP/1.1\r\nHost: vault.test\r\nConnection: close\r\n\r\n")
    check("HTTP", int(s.recv(4096).split()[1]), 403)
sys.exit(bool(bad))
PY
echo "ok   ssl_client_keys: закрытый сайт открыт только своему ключу"
# Программа входа упала посреди вопроса и поднимается: доступа нет.
closed() {
    curl --silent --max-time 20 -w '%{http_code}' --cacert "$certs/ca.pem" -b "who=$1" \
        --resolve "blog.test:$tls_port:127.0.0.1" "https://blog.test:$tls_port/closed/a" | tr '\n' ' '
}
got="$(closed exit) $(closed ann)"
[[ $got == "Login Check Failed 503 "* ]] || fail "программа входа упала: $got"
[[ $got == *"Login Check Failed 503" || $got == *"GET ann 0 200" ]] || fail "программа входа поднимается: $got"
for ((i = 0; i < 60; i++)); do [[ $(closed ann) == "GET ann 0 200" ]] && break; sleep 1; done
((i < 60)) || fail "вход не вернулся после перезапуска программы: $(closed ann)"
echo "ok   auth_request: падение программы входа доступ не открыло, после перезапуска вход работает"
# Неудачные входы: последними — решение замедляет адрес всего теста.
login() { # login РАЗ [КЛЮЧИ curl]
    local n=$1 i
    shift
    for ((i = 0; i < n; i++)); do
        curl --silent --max-time 20 -o /dev/null -w '%{http_code}\n' --cacert "$certs/ca.pem" \
            --resolve "blog.test:$tls_port:127.0.0.1" "$@" "https://blog.test:$tls_port/login"
    done | sort | uniq -c | awk '{ printf "%s×%s ", $1, $2 }'
}
got="$(login 12)$(login 12 --data right)$(login 9 --data wrong)"
[[ $got == "12×401 12×200 9×401 " ]] || fail "ответы /login: $got"
grep -q login-failed <<<"$(console bans </dev/null)" && fail "решение раньше порога: $(console bans </dev/null)"
login 1 --data wrong >/dev/null
bans=$(console bans </dev/null)
grep -q "soft.*login-failed" <<<"$bans" || fail "нет решения после десяти неверных паролей: $bans"
echo "ok   login_failed: десять неверных паролей — $(grep login-failed <<<"$bans" | head -1); 12 страниц входа и 12 верных не считались"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
echo "ok   domains: сертификаты по серверам"
