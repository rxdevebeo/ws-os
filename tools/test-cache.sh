#!/usr/bin/env bash
# Кэш ответов входной точки (этап 9, manifests/cache.toml: бюджет 1 МиБ) в QEMU:
#   - попадание: второй GET — из кэша (X-Cache: hit, Age), приложение
#     вызвано один раз; тело 200 КиБ из кадров совпадает побайтно;
#   - объединение промахов: 20 одновременных GET к медленному адресу —
#     один вызов приложения;
#   - сброс, пока программа отвечает: следующий ответ сохраняется;
#   - Vary: Accept-Encoding: свой ответ на набор сжатий клиента;
#   - HEAD — заголовок ответа GET из кэша;
#   - stale-if-error: программа отвечает 500 — клиент получает прежний ответ;
#   - мягкий сброс: прежний ответ, пока обновляется, новый — после;
#   - не хранятся: private, Set-Cookie, Vary (другой), Authorization, POST, ответ
#     больше предела записи; Range — мимо кэша, условный запрос — из кэша;
#   - stale-while-revalidate: после срока — устаревший ответ сразу и одно
#     фоновое обновление, затем свежий;
#   - инвалидация из приложения (/sys/wsos/cache): путь и префикс;
#     программе без порта входной точки запись запрещена (нет такой — не
#     проверяется здесь, см. test-control: /sys-write);
#   - бюджет: поток одноразовых ответов по 50 КиБ не выходит за 256 кадров
#     и не вытесняет частый ответ (TinyLFU);
#   - две программы: сброс одной (all, prefix /) не трогает ответов другой,
#     а /sys/wsos/cache без machine_stats показывает только своё;
#   - консоль: cache, purge.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip cache: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
keys=out/test-cache-ssh
rm -rf "$keys"
mkdir -p "$keys"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
source tools/qemu-server.sh
ok() { echo "ok   $*"; }
export ROOTFS=$rootfs MANIFEST=manifests/cache.toml MEMORY=2G CPU=max TIMEOUT=240 APP_PORT=3000
# Порт соседней программы other — на хосте HOST_PORT+3.
export TLS_PORT=3100
start_server cache
trap 'rm -rf "$keys"; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
port=$((HOST_PORT + 2))
console() {
    timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
for ((i = 0; i < 180; i++)); do
    curl --silent --fail --max-time 2 "http://127.0.0.1:$port/" >/dev/null && break
    sleep 1
done
((i < 180)) || fail "порт $port не отвечает"
log_has "response cache: 1 MiB (256 frames), objects up to 256 KiB" || fail "кэш не включён: $(grep -a 'response cache' "$log" | tail -1)"
ok "кэш включён: 1 МиБ, ответ до 256 КиБ"

for ((i = 0; i < 120; i++)); do
    curl --silent --fail --max-time 2 "http://127.0.0.1:$((port + 1))/" >/dev/null && break
    sleep 1
done
((i < 120)) || fail "порт $((port + 1)) не отвечает"
python3 -I - "$port" <<'PY'
import hashlib, http.client, json, sys, threading, time
port = int(sys.argv[1])
failed = False

def get(path, method="GET", headers=None, body=None, at=port):
    c = http.client.HTTPConnection("127.0.0.1", at, timeout=20)
    c.request(method, path, body=body, headers=headers or {})
    r = c.getresponse()
    data = r.read()
    c.close()
    return r.status, {k.lower(): v for k, v in r.getheaders()}, data

def calls():
    return json.loads(get("/stats")[2])["cached"]

def check(cond, text):
    global failed
    print(("ok   " if cond else "FAIL ") + text, flush=True)
    failed |= not cond

# Попадание.
c0 = calls()
s1, h1, b1 = get("/cached?ttl=60&k=a")
s2, h2, b2 = get("/cached?ttl=60&k=a")
check(s1 == s2 == 200 and "x-cache" not in h1 and h2.get("x-cache") == "hit" and b1 == b2 and calls() - c0 == 1,
      f"попадание: второй ответ из кэша (X-Cache {h2.get('x-cache')}, Age {h2.get('age')}), вызовов {calls() - c0}")
check(h2.get("cache-control") == "s-maxage=60" and h2.get("content-length") == str(len(b2)),
      "заголовки сохранены: Cache-Control, Content-Length")
_, h, _ = get("/cached?ttl=60&k=a", headers={"If-None-Match": '"x"'})
check(h.get("x-cache") == "hit", "условный запрос получает ответ из кэша")
c0 = calls()
_, h, _ = get("/cached?ttl=60&k=a", headers={"Range": "bytes=0-3"})
check("x-cache" not in h and calls() - c0 == 1, "запрос с Range — мимо кэша")
# Ключ — Host и путь: другой запрос — промах.
_, h, _ = get("/cached?ttl=60&k=a&x=1")
check("x-cache" not in h, "другая строка запроса — другой ответ")

# Большое тело — из кадров побайтно.
c0 = calls()
_, _, big1 = get("/cached?ttl=60&k=big&size=200000")
_, hb, big2 = get("/cached?ttl=60&k=big&size=200000")
check(hb.get("x-cache") == "hit" and hashlib.sha256(big1).digest() == hashlib.sha256(big2).digest() and len(big2) > 200000
      and calls() - c0 == 1, f"тело {len(big2)} байт из кэша совпадает (SHA-256)")
c0 = calls()
get("/cached?ttl=60&k=huge&size=300000")
_, hh, _ = get("/cached?ttl=60&k=huge&size=300000")
check("x-cache" not in hh and calls() - c0 == 2, "ответ больше предела записи (256 КиБ) не хранится")

# Объединение промахов.
c0 = calls()
results = []
def one():
    results.append(get("/cached?ttl=60&ms=700&k=slow"))
start = time.monotonic()
ts = [threading.Thread(target=one) for _ in range(20)]
[t.start() for t in ts]
[t.join() for t in ts]
took = time.monotonic() - start
bodies = {r[2] for r in results}
check(len(results) == 20 and all(r[0] == 200 for r in results) and len(bodies) == 1 and calls() - c0 == 1,
      f"20 одновременных промахов — 1 вызов приложения ({calls() - c0}), за {took:.2f} с")

# Сброс, пока ведущий ждёт программу: его ответ уже не сохранить, и следующий
# запрос ждёт не его, а сохраняет свой.
c0 = calls()
lead = threading.Thread(target=get, args=("/cached?ttl=60&ms=1500&k=lead",))
lead.start()
time.sleep(0.4)
r = get("/purge?path=/cached?ttl=60%26ms=1500%26k=lead")[2]
_, _, fresh = get("/cached?ttl=60&ms=1500&k=lead")
lead.join()
_, h, b = get("/cached?ttl=60&ms=1500&k=lead")
check(r == b"purged\n" and h.get("x-cache") == "hit" and b == fresh and calls() - c0 == 2,
      f"сброс во время ответа ведущего: новый ответ сохранён, вызовов {calls() - c0}")

# Не хранится.
for path, headers, what in [
    ("/private", {}, "private"),
    ("/cookie", {}, "Set-Cookie"),
    ("/vary", {}, "Vary"),
    ("/cached?ttl=60&k=auth", {"Authorization": "Bearer x"}, "запрос с Authorization"),
]:
    c0 = calls()
    a = get(path, headers=headers)
    b = get(path, headers=headers)
    check("x-cache" not in b[1] and calls() - c0 == 2, f"не хранится: {what}")
# Некэшируемый адрес: одновременные запросы не ждут друг друга (мимо кэша).
c0 = calls()
results = []
def slowpass():
    results.append(get("/work?ms=2000"))
get("/work?ms=2000")  # первый раз объединяется с ведущим, дальше — мимо кэша
start = time.monotonic()
ts = [threading.Thread(target=slowpass) for _ in range(6)]
[t.start() for t in ts]
[t.join() for t in ts]
took = time.monotonic() - start
# Ждали бы ведущего — вышло бы не меньше 4 с.
check(took < 3.5, f"6 одновременных запросов к некэшируемому адресу — параллельно, {took:.2f} с")
st, _, _ = get("/echo", method="POST", body=b"x")
check(st == 200, "POST идёт мимо кэша")

# stale-while-revalidate.
c0 = calls()
get("/cached?ttl=1&swr=30&k=swr")
time.sleep(2.2)
s, h, b = get("/cached?ttl=1&swr=30&k=swr")
check(h.get("x-cache") == "stale" and b.startswith(b"call "), f"после срока — устаревший ответ сразу (X-Cache {h.get('x-cache')}, Age {h.get('age')})")
time.sleep(0.5)
s, h2, b2 = get("/cached?ttl=1&swr=30&k=swr")
check(h2.get("x-cache") == "hit" and b2 != b and calls() - c0 == 2, f"фоновое обновление: свежий ответ, вызовов {calls() - c0}")
# 304 на попадание.
tag = {"If-None-Match": '"v1"'}
c0 = calls()
get("/cached?ttl=60&k=etag&etag=1")
s, h, b = get("/cached?ttl=60&k=etag&etag=1", headers=tag)
check(s == 304 and b == b"" and h.get("x-cache") == "hit" and h.get("etag") == '"v1"' and "content-type" not in h
      and "content-length" not in h and calls() - c0 == 1, f"If-None-Match совпал — 304 из кэша ({s}, {h})")
s, h, b = get("/cached?ttl=60&k=etag&etag=1", headers={"If-None-Match": '"v0"'})
check(s == 200 and h.get("x-cache") == "hit" and b.startswith(b"call "), "If-None-Match не совпал — 200 из кэша")
# Фоновое обновление от условного запроса: программа не видит условия и
# отвечает телом, запись становится свежей.
get("/cached?ttl=1&swr=30&k=etagswr&etag=1")
time.sleep(2.2)
s, h, _ = get("/cached?ttl=1&swr=30&k=etagswr&etag=1", headers=tag)
time.sleep(0.5)
_, h2, _ = get("/cached?ttl=1&swr=30&k=etagswr&etag=1")
check(s == 304 and h.get("x-cache") == "stale" and h2.get("x-cache") == "hit",
      f"условный запрос к устаревшему — 304 и обновление ({s} {h.get('x-cache')}, затем {h2.get('x-cache')})")
# Без swr — после срока промах.
get("/cached?ttl=1&k=noswr")
time.sleep(2.2)
_, h, _ = get("/cached?ttl=1&k=noswr")
check("x-cache" not in h, "без stale-while-revalidate после срока — промах")

# HEAD — из ответа на GET, без тела и без программы.
get("/cached?ttl=60&k=head")
c0 = calls()
s, h, b = get("/cached?ttl=60&k=head", method="HEAD")
check(s == 200 and b == b"" and h.get("x-cache") == "hit" and int(h["content-length"]) > 0 and calls() == c0,
      f"HEAD — из кэша ({h.get('x-cache')}, Content-Length {h.get('content-length')})")

# Vary: Accept-Encoding.
enc = lambda v: get("/compressed", headers={"Accept-Encoding": v} if v else {})
c0 = calls()
first = enc("gzip, br")
same = [enc("br;q=0.5, gzip"), enc("GZIP,br")]
plain = [enc(""), enc("identity")]
check(all(r[1].get("x-cache") == "hit" and r[2] == first[2] and r[1].get("content-encoding") == "gzip" for r in same),
      "сжатый ответ — из кэша клиентам с тем же набором сжатий")
check("x-cache" not in plain[0][1] and plain[0][2].startswith(b"call ") and plain[1][1].get("x-cache") == "hit"
      and "content-encoding" not in plain[1][1] and calls() - c0 == 2,
      f"клиенту без сжатия — свой ответ, вызовов {calls() - c0}")
_, h, _ = enc("gzip, identity;q=0")
check("x-cache" not in h, "клиент отказался от ответа без сжатия — мимо кэша")

# stale-if-error.
good = get("/price")[2]
get("/break?on=1")
time.sleep(2.2)
s, h, b = get("/price")
check(s == 200 and b == good and h.get("x-cache") == "stale", f"программа отвечает 500 — прежний ответ ({s}, {h.get('x-cache')})")
get("/break?on=0")
s, h, b = get("/price")
check(s == 200 and b != good and "x-cache" not in h, "программа снова отвечает — новый ответ")

# Мягкий сброс.
get("/cached?ttl=60&k=soft")
old = get("/cached?ttl=60&k=soft")[2]
r = get("/purge?soft&path=/cached?ttl=60%26k=soft")[2]
_, h1, b1 = get("/cached?ttl=60&k=soft")
time.sleep(0.5)
_, h2, b2 = get("/cached?ttl=60&k=soft")
check(r == b"purged\n" and h1.get("x-cache") == "stale" and b1 == old and h2.get("x-cache") == "hit" and b2 != old,
      f"мягкий сброс: прежний ответ ({h1.get('x-cache')}), затем новый ({h2.get('x-cache')})")

# Инвалидация из приложения.
get("/cached?ttl=60&k=p1")
get("/cached?ttl=60&k=p2")
get("/cached?ttl=60&k=p1")
r = get("/purge?path=/cached?ttl=60%26k=p1")[2]
_, h1, _ = get("/cached?ttl=60&k=p1")
_, h2, _ = get("/cached?ttl=60&k=p2")
check(r == b"purged\n" and "x-cache" not in h1 and h2.get("x-cache") == "hit", f"purge пути: удалён только он ({r!r})")
r = get("/purge?path=/cached*")[2]
_, h2, _ = get("/cached?ttl=60&k=p2")
check(r == b"purged\n" and "x-cache" not in h2, "purge префикса")

# Две программы: каждая сбрасывает и видит только своё.
other = port + 1
hit = lambda at, k: get(f"/cached?ttl=600&k={k}", at=at)[1].get("x-cache") == "hit"
for at in (port, other):
    get("/cached?ttl=600&k=mine", at=at)
    get("/cached?ttl=600&k=mine", at=at)
# Очередь сбросов общая: одной программе — не больше 256 команд.
r = [get("/purge?path=/no" + "%0Aall" * n, at=other)[2] for n in (100, 256)]
check(r == [b"purged\n", b"error EINVAL\n"], f"больше 256 сбросов одной записью — отказ ({r})")
r = [get(f"/purge?path={p}", at=other)[2] for p in ("all", "/*")]
check(r == [b"purged\n"] * 2 and hit(port, "mine") and not hit(other, "mine"),
      f"all и prefix / соседней программы: её ответы сброшены, ответы app целы ({r})")
hit(other, "mine")
get("/purge?path=all")
check(hit(other, "mine") and not hit(port, "mine"), "all программы app не трогает ответы соседней")
own = get("/cache-stats", at=other)[2].decode().split()
check(own[:4] == ["entries", "1", "frames", "1"] and "hits" not in own, f"соседняя видит в /sys/wsos/cache только своё: {' '.join(own)}")

# Бюджет и TinyLFU: частый ответ переживает поток одноразовых.
for _ in range(6):
    get("/cached?ttl=600&k=hot&size=20000")
for i in range(80):
    get(f"/cached?ttl=600&k=scan{i}&size=50000")
_, h, _ = get("/cached?ttl=600&k=hot&size=20000")
stats = dict(l.split(" ", 1) for l in get("/cache-stats")[2].decode().splitlines() if " " in l)
frames = int(stats["frames"].split()[0])
check(h.get("x-cache") == "hit", f"частый ответ пережил 80 одноразовых по 50 КиБ (rejected {stats['rejected']}, evicted {stats['evicted']})")
check(frames <= 256, f"кадров в кэше {frames} из 256")
print("     " + ", ".join(f"{k} {stats[k]}" for k in ["entries", "hit_ratio", "stale_share", "hits", "stale", "misses", "coalesced", "pass", "stored", "rejected", "upstream"]))

# Замер: 8 клиентов keep-alive по 300 запросов — ответ из кэша против
# того же короткого ответа от приложения.
def bench(path):
    lat = []
    def worker():
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
        for _ in range(300):
            t = time.monotonic()
            c.request("GET", path)
            r = c.getresponse()
            r.read()
            check(r.status == 200, f"замер {path}: статус {r.status}") if r.status != 200 else None
            lat.append(time.monotonic() - t)
        c.close()
    get(path)
    start = time.monotonic()
    ts = [threading.Thread(target=worker) for _ in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    took = time.monotonic() - start
    lat.sort()
    return len(lat) / took, lat[len(lat) // 2] * 1000, lat[len(lat) * 95 // 100] * 1000
up = bench("/")
hit = bench("/cached?ttl=600&k=bench")
print(f"     замер: приложение {up[0]:.0f} запросов/с (p50 {up[1]:.1f} мс, p95 {up[2]:.1f} мс), "
      f"кэш {hit[0]:.0f} запросов/с (p50 {hit[1]:.1f} мс, p95 {hit[2]:.1f} мс)")
sys.exit(1 if failed else 0)
PY

out=$(console cache)
grep -q "^hit_ratio " <<<"$out" && ok "консоль: cache ($(grep '^entries' <<<"$out"), $(grep '^hit_ratio' <<<"$out"))" || fail "консоль cache: $out"
out=$(console purge soft '/cached*')
grep -q "^purged [1-9]" <<<"$out" && ok "консоль: purge soft — $out" || fail "консоль purge soft: $out"
out=$(console purge all)
grep -q "^purged [0-9]" <<<"$out" && ok "консоль: purge all — $out" || fail "консоль purge: $out"
entries=$(console cache | awk '/^entries/ {print $2}')
[[ $entries == 0 ]] && ok "после purge all записей 0" || fail "после purge all записей $entries"
metrics=$(curl --silent --max-time 5 "http://127.0.0.1:$port/" >/dev/null; console metrics)
grep -q "^gw_cache_hits [1-9]" <<<"$metrics" && ok "метрики: $(grep -E '^gw_cache_(hits|misses|stored|upstream) |^gw_upstream ' <<<"$metrics" | tr '\n' ' ')" || fail "метрики кэша: нет gw_cache_hits"
log_lacks "panic" || fail "паника ядра"
