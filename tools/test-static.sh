#!/usr/bin/env bash
# Файлы выпуска через входную точку (п. 2;
# kernel/src/assets.rs, manifests/static.toml) в QEMU:
#   - root, index, alias, обычные имена (пробел, кириллица), типы;
#     каталог без / — 301; каталог без index — 404;
#   - наружу не выходит: код рядом с каталогом, имена с точки, .., ссылка
#     за пределы каталога, файл, созданный программой на ходу; исходники и
#     настройки (.php, .sql), их копии и ссылки на них; страница программы,
#     которая начинается с <?php, — 500;
#   - ETag и 304, Range (206, 416, If-Range), HEAD, 405;
#   - готовые .br и .gz по Accept-Encoding, Vary;
#   - картинка в AVIF и WebP по Accept, самая короткая;
#   - error_page: 504, 429 и карантин — страница выпуска браузеру, короткий
#     ответ остальным; ошибка самой программы не подменяется;
#   - expires, add_header, security_headers, deny;
#   - try_files: страница одностраничного приложения и программа;
#   - release live: сразу новые файлы, у неизменённого файла тег прежний;
#     медленное скачивание из прежнего выпуска доходит целиком, память
#     выпуска освобождается после него.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip static: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN ROOTFS=${WSOS_TARGET_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/target}/rootfs-static tools/bun-rootfs.sh)
source tools/env.sh
export HOST_PORT=${HOST_PORT:-18380}
source tools/qemu-server.sh

work=$(mktemp -d "${TMPDIR:-/tmp}/wsos-static.XXXXXX")
keys=$work/ssh
secrets=$work/secrets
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

# Большой файл для медленного скачивания: больше буферов TCP и NAT QEMU.
head -c $((24 << 20)) /dev/urandom >"$work/big.bin"
app() { # app ВЕРСИЯ → каталог
    local d=$work/app-$1
    local p=$d/public
    mkdir -p "$p/docs" "$p/empty" "$p/assets" "$p/private" "$p/.well-known" "$p/.git" "$d/.next/static"
    cat >"$d/server.js" <<JS
import { writeFileSync } from "fs";
let made = "ok";
try { writeFileSync("/app/public/made.txt", "made at run time"); } catch (e) { made = String(e?.code); }
Bun.serve({
  port: Number(process.env.PORT ?? 3000),
  fetch: async (req) => req.url.endsWith("/slow") ? (await Bun.sleep(4000), new Response("late"))
    : req.url.endsWith("/own") ? new Response("own", { status: 503 }) : req.url.endsWith("/api/broken") ? new Response("<?php \$secret", { headers: { "Content-Type": "text/html" } })
    : req.url.endsWith("/api/raw") ? new Response("<?php text") : new Response("app $1 " + req.method + " " + new URL(req.url).pathname + " " + made),
});
JS
    echo "<h1>index $1</h1>" >"$p/index.html"
    echo "docs" >"$p/docs/index.html"
    echo "about" >"$p/about.html"
    echo "<h1>down $1</h1>" >"$p/down.html"
    echo "<h1>busy</h1>" >"$p/busy.html"
    # Шлюз байты картинки не разбирает: отличаются они длиной.
    printf 'JPEG-JPEG-JPEG' >"$p/photo.jpg"
    printf 'WEBP-WEBP' >"$p/photo.jpg.webp"
    printf 'AVIF' >"$p/photo.jpg.avif"
    printf 'PNG' >"$p/icon.png"
    printf 'AVIF-LONGER' >"$p/icon.png.avif"
    echo "file" >"$p/empty/a.txt"
    echo "кириллица" >"$p/о нас.txt"
    echo "secret" >"$p/.env"
    echo "secret" >"$p/.git/config"
    echo "secret" >"$p/private/x.txt"
    echo "<?php secret" >"$p/index.php"
    echo "secret" >"$p/dump.sql.bak"
    ln -s index.php "$p/page.txt"
    echo "contact" >"$p/.well-known/security.txt"
    echo "chunk" >"$d/.next/static/chunk.js"
    seq 1 2000 >"$p/assets/app-4f3a9c1b.js"
    gzip -9nk "$p/assets/app-4f3a9c1b.js"
    # Шлюз байты варианта не разбирает: метка вместо настоящего Brotli.
    printf 'BROTLI' >"$p/assets/app-4f3a9c1b.js.br"
    printf '0123456789' >"$p/digits.bin"
    ln -s ../server.js "$p/leak.js"
    ln -s docs/index.html "$p/link.html"
    [[ $1 == v2 ]] && cp "$work/big.bin" "$p/big.bin"
    echo "$d"
}
{ read -r base; read -r layer; } < <(tools/rootfs-layers.sh "$rootfs" "$(app v1)")
export ROOTFS=$layer BASE=$base SECRETS=$secrets MANIFEST=manifests/static.toml MEMORY=2G CPU=max SMP=2 TIMEOUT=300 WSOS_TRUST_GATEWAY=0 \
    APP_PORT=80 DATA_DISK=$work/data.img RELEASE_DISK=$work/releases.img
slow=1
[[ ${WSOS_QEMU_ACCEL:-auto} != tcg && -w /dev/kvm ]] || slow=8
cleanup() {
    kill ${reader:-} ${qemu:-} 2>/dev/null || true
    wait ${reader:-} ${qemu:-} 2>/dev/null || true
    rm -rf "$work"
}
start_server static
trap cleanup EXIT
port=$((HOST_PORT + 2))
get() { curl --silent --max-time 20 -H "Host: ${2:-site.test}" "http://127.0.0.1:$port$1"; }
ssh_opts=(-F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
    -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client")
console() { timeout 300 ssh "${ssh_opts[@]}" wsos@127.0.0.1 "$@"; }
wait_log() {
    for ((i = 0; i < $2 * slow; i++)); do
        grep -aq "$1" "$log" && return 0
        sleep 1
    done
    return 1
}
deploy() { # deploy ВЕРСИЯ --live|--no-reboot
    WSOS_SSH_KEY=$keys/client WSOS_SSH_PORT=$((HOST_PORT + 1)) WSOS_SSH_INSECURE=1 WSOS_RELEASE_KEY=$work/release \
        tools/wsos deploy wsos@127.0.0.1 --untested --manifest "$MANIFEST" --base "$base" --app "$(app "$1")" "$2" 2>&1
}
for ((i = 0; i < 60 * slow; i++)); do
    [[ $(get /api/x) == "app v1 "* ]] && break
    sleep 1
done
[[ $(get /api/x) == "app v1 GET /api/x"* ]] || fail "программа не отвечает: $(get /api/x || true)"

python3 -I - "$port" "$work/app-v1/public" <<'PY' || fail "проверки файлов"
import gzip, socket, sys
port, public = int(sys.argv[1]), sys.argv[2]
failed = []
def ask(path, name="site.test", method="GET", extra="", body=b""):
    s = socket.create_connection(("127.0.0.1", port), timeout=30)
    s.sendall(f"{method} {path} HTTP/1.1\r\nHost: {name}\r\n{extra}Connection: close\r\n\r\n".encode() + body)
    out = b""
    while chunk := s.recv(65536):
        out += chunk
    s.close()
    head, _, rest = out.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    h = {}
    for l in lines[1:]:
        k, _, v = l.partition(":")
        assert k.lower() not in h, f"{path}: {k} дважды"
        h[k.lower()] = v.strip()
    return int(lines[0].split()[1]), h, rest
def check(what, cond):
    print(("ok   " if cond else "FAIL ") + what)
    if not cond:
        failed.append(what)

st, h, b = ask("/")
check("/ → index.html", (st, b) == (200, b"<h1>index v1</h1>\n") and h["content-type"] == "text/html; charset=utf-8")
check("без expires — no-cache, сильный ETag", h["cache-control"] == "no-cache" and h["etag"].startswith('"'))
check("security_headers", h.get("x-content-type-options") == "nosniff")
etag = h["etag"]
st, h, b = ask("/", extra=f"If-None-Match: {etag}\r\n")
check("If-None-Match → 304 без тела", st == 304 and b == b"" and h["etag"] == etag and "content-length" not in h)
check("имя с пробелом и кириллицей", ask("/%D0%BE%20%D0%BD%D0%B0%D1%81.txt")[2].decode() == "кириллица\n")
st, h, _ = ask("/docs?a=1")
check("каталог без / → 301", st == 301 and h["location"] == "/docs/?a=1")
check("//docs → 308 на этот же сайт", ask("//docs")[1].get("location") == "/docs")
check("/docs/ → index.html", ask("/docs/")[2] == b"docs\n")
check("каталог без index → 404", ask("/empty/")[0] == 404 and ask("/empty")[0] == 404)
check("ссылка внутри каталога", ask("/link.html")[2] == b"docs\n")
check("alias", ask("/_next/static/chunk.js")[2] == b"chunk\n")
check("expires = 30d", ask("/_next/static/chunk.js")[1]["cache-control"] == "public, max-age=2592000")
check("/.well-known/", ask("/.well-known/security.txt")[2] == b"contact\n")
for p in ["/index.php", "/%69ndex.pHp", "/dump.sql.bak", "/page.txt", "/.env", "/%2eenv", "/.git/config", "/server.js", "/leak.js", "/made.txt", "/nope", "/assets/nope.js"]:
    st, h, b = ask(p)
    check(f"{p} → 404", st == 404 and b"secret" not in b and "immutable" not in h.get("cache-control", ""))
for p in ["/../server.js", "/%2e%2e/server.js", "/docs/..%2f..%2fserver.js", "/a%00b"]:
    check(f"{p} → 400", ask(p)[0] == 400)
check("deny действует на файлы", ask("/private/x.txt")[0] == 403 and ask("/%70rivate/x.txt")[0] == 403)

st, h, b = ask("/", method="HEAD")
check("HEAD", st == 200 and b == b"" and h["content-length"] == "18")
st, h, _ = ask("/", method="POST", extra="Content-Length: 3\r\n", body=b"abc")
check("POST → 405", st == 405 and h["allow"] == "GET, HEAD")
st, h, b = ask("/digits.bin", extra="Range: bytes=2-4\r\n")
check("Range → 206", (st, b) == (206, b"234") and h["content-range"] == "bytes 2-4/10")
tag = h["etag"]
check("Range с конца", ask("/digits.bin", extra="Range: bytes=-3\r\n")[2] == b"789")
st, h, b = ask("/digits.bin", extra="Range: bytes=10-\r\n")
check("Range за концом → 416", st == 416 and h["content-range"] == "bytes */10" and b == b"")
check("If-Range совпал", ask("/digits.bin", extra=f"Range: bytes=0-0\r\nIf-Range: {tag}\r\n")[0] == 206)
check("If-Range другой → 200", ask("/digits.bin", extra='Range: bytes=0-0\r\nIf-Range: "x"\r\n')[2] == b"0123456789")

js = "/assets/app-4f3a9c1b.js"
plain = open(public + js, "rb").read()
st, h, b = ask(js)
check("файл с вариантами без Accept-Encoding", b == plain and h["vary"] == "Accept-Encoding" and "content-encoding" not in h)
check("expires = max и add_header", h["cache-control"] == "public, max-age=31536000, immutable" and h["access-control-allow-origin"] == "*")
st, g, b = ask(js, extra="Accept-Encoding: gzip, deflate\r\n")
check(".gz", g["content-encoding"] == "gzip" and gzip.decompress(b) == plain and g["content-type"].startswith("text/javascript"))
st, r, b = ask(js, extra="Accept-Encoding: gzip, deflate, br, zstd\r\n")
check(".br", r["content-encoding"] == "br" and b == b"BROTLI")
check("теги вариантов разные", len({h["etag"], g["etag"], r["etag"]}) == 3)

st, h, b = ask("/photo.jpg")
check("картинка без Accept — исходная, Vary", b == b"JPEG-JPEG-JPEG" and h["content-type"] == "image/jpeg" and h["vary"] == "Accept")
st, a, b = ask("/photo.jpg", extra="Accept: image/avif,image/webp,*/*;q=0.8\r\n")
check("AVIF", b == b"AVIF" and a["content-type"] == "image/avif" and a["vary"] == "Accept" and "content-encoding" not in a)
st, w, b = ask("/photo.jpg", extra="Accept: image/webp,*/*\r\n")
check("WebP", b == b"WEBP-WEBP" and w["content-type"] == "image/webp")
check("теги картинок разные", len({h["etag"], a["etag"], w["etag"]}) == 3)
check("картинка: 304 по своему тегу", ask("/photo.jpg", extra=f"Accept: image/avif\r\nIf-None-Match: {a['etag']}\r\n")[0] == 304)
check("картинка: Range варианта", ask("/photo.jpg", extra="Accept: image/avif\r\nRange: bytes=0-1\r\n")[2] == b"AV")
check("вариант длиннее исходной не берётся", ask("/icon.png", extra="Accept: image/avif\r\n")[2] == b"PNG")

browser = "Accept: text/html,*/*;q=0.8\r\n"
st, h, b = ask("/slow", "pages.test", extra=browser)
check("error_page: 504 браузеру", (st, b) == (504, b"<h1>down v1</h1>\n") and h["content-type"].startswith("text/html") and h["cache-control"] == "no-store")
st, h, b = ask("/slow", "pages.test")
check("error_page: 504 программе — коротко", st == 504 and b == b"Gateway Timeout\n")
check("error_page: ошибка программы — её ответ", ask("/own", "pages.test", extra=browser)[2] == b"own")
got = [ask("/limited", "pages.test", extra=browser) for _ in range(3)]
check("error_page: 429", got[2][0] == 429 and got[2][2] == b"<h1>busy</h1>\n" and got[2][1]["retry-after"] == "1")

st, h, b = ask("/users/7", "spa.test")
check("spa: незнакомый путь → index.html, no-cache", b == b"<h1>index v1</h1>\n" and h["cache-control"] == "no-cache")
check("spa: файл с expires", ask("/about.html", "spa.test")[1]["cache-control"] == "public, max-age=3600")
check("spa: /.env → 404", ask("/.env", "spa.test")[0] == 404)
check("mixed: $uri.html", ask("/about", "mixed.test")[2] == b"about\n")
check("mixed: нет файла → программа", ask("/nope", "mixed.test")[2].startswith(b"app v1 GET /nope"))
st, h, b = ask("/api/broken")
check("программа отдала исходник страницей → 500", st == 500 and b"secret" not in b)
check("исходник как текст — отдаётся", ask("/api/raw")[2] == b"<?php text")
check("mixed: исходник → программа", ask("/index.php", "mixed.test")[2].startswith(b"app v1 GET /index.php"))
check("mixed: POST на файл → программе", ask("/about.html", "mixed.test", "POST", "Content-Length: 1\r\n", b"a")[2].startswith(b"app v1 POST /about.html"))

# Запросы подряд в одном соединении: ответы не сбиваются после 304, 206 и HEAD.
s = socket.create_connection(("127.0.0.1", port), timeout=30)
reqs = [("GET", f"If-None-Match: {etag}\r\n"), ("HEAD", ""), ("GET", "Range: bytes=0-2\r\n"), ("GET", "Connection: close\r\n")]
s.sendall("".join(f"{m} / HTTP/1.1\r\nHost: site.test\r\n{e}\r\n" for m, e in reqs).encode())
out = b""
while chunk := s.recv(65536):
    out += chunk
check("конвейер из четырёх запросов", out.count(b"HTTP/1.1 ") == 4 and out.endswith(b"\r\n\r\n<h1>index v1</h1>\n"))
sys.exit(1 if failed else 0)
PY
(($(metric gw_files) > 10)) || fail "метрика gw_files: $(metric gw_files)"
tag() { curl --silent --max-time 20 -o /dev/null -D - -H "Host: site.test" "http://127.0.0.1:$port$1" | tr -d '\r' | awk 'tolower($1) == "etag:" { print $2 }'; }
index_tag=$(tag /)
docs_tag=$(tag /docs/)

# Подмена выпуска: файлы — сразу новые; тег неизменённого файла прежний.
out=$(deploy v2 --live) || fail "deploy v2: $out"
[[ $(get /) == "<h1>index v2</h1>" ]] || fail "после подмены: $(get /)"
[[ $(tag /docs/) == "$docs_tag" && $(tag /) != "$index_tag" ]] || fail "теги после подмены"
echo "ok   release live: новые файлы, тег неизменённого файла прежний"
out=$(console release confirm </dev/null) || fail "release confirm: $out"

# Медленное скачивание из v2 (поколение 1) во время подмены на v3: память
# слоя v2 нельзя освободить, пока файл не ушёл. Выпуск записан заранее: так
# скачивание короче. Медленнее нескольких сотен КиБ/с читать нельзя: NAT
# QEMU забирает мегабайты вперёд, затем молчит дольше SEND_STALL_MS, и ядро
# сбрасывает клиента как зависшего.
out=$(deploy v3 --no-reboot) || fail "deploy v3: $out"
python3 -I - "$port" "$work" <<'PY' &
import hashlib, os, socket, sys, time
port, work = int(sys.argv[1]), sys.argv[2]
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
s.settimeout(120)
s.connect(("127.0.0.1", port))
s.sendall(b"GET /big.bin HTTP/1.1\r\nHost: site.test\r\nConnection: close\r\n\r\n")
out = bytearray()
while chunk := s.recv(16384):
    out += chunk
    if not os.path.exists(work + "/drain"):
        open(work + "/reading", "w").close()
        time.sleep(0.03)
body = bytes(out).partition(b"\r\n\r\n")[2]
same = hashlib.sha256(body).digest() == hashlib.sha256(open(work + "/big.bin", "rb").read()).digest()
open(work + "/result", "w").write("same" if same else f"differs: {len(body)} bytes")
PY
reader=$!
for ((i = 0; i < 60; i++)); do [[ -e $work/reading ]] && break; sleep 1; done
[[ -e $work/reading ]] || fail "медленное скачивание не началось"
out=$(console release live </dev/null) || fail "release live: $out"
[[ $(get /) == "<h1>index v3</h1>" ]] || fail "после второй подмены: $(get /)"
[[ $(curl --silent -o /dev/null -w '%{http_code}' -H "Host: site.test" "http://127.0.0.1:$port/big.bin") == 404 ]] ||
    fail "файл v2 отдаётся из v3"
out=$(console release confirm </dev/null) || fail "release confirm v3: $out"
sleep 5
kill -0 $reader 2>/dev/null || fail "скачивание кончилось раньше проверки: $(cat "$work/result" 2>/dev/null)"
log_lacks "swap: generation 1 freed" || fail "память v2 освобождена во время скачивания"
touch "$work/drain"
wait $reader || fail "скачивание оборвано"
[[ $(cat "$work/result") == same ]] || fail "файл v2 повреждён: $(cat "$work/result")"
wait_log "swap: generation 1 freed" 30 || fail "память v2 не освобождена: $(grep -a 'swap:' "$log")"
echo "ok   медленное скачивание пережило подмену, память выпуска освобождена после него"
# Карантин: страница владельца у сайта, где она задана, иначе без имени системы.
out=$(console quarantine app </dev/null) || fail "quarantine: $out"
page() { curl --silent --max-time 20 -w ' %{http_code}' -H "Accept: text/html" -H "Host: $1" "http://127.0.0.1:$port/api/x"; }
[[ $(page pages.test) == "<h1>down v3</h1>"*" 503" ]] || fail "страница карантина: $(page pages.test)"
got=$(page site.test)
[[ $got == *"Under maintenance"*" 503" && $got != *WS-OS* ]] || fail "страница карантина по умолчанию: $got"
echo "ok   карантин: страница из выпуска, без неё — нейтральная"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
echo "ok   static"
