#!/usr/bin/env bash
# Автоматическая проверка сайта в QEMU: этап 4 (ramdisk) и этап 5 (диск AHCI).
#   tools/test-site.sh [ahci|ramdisk]   по умолчанию ahci
#   MAX_HEALTHZ_MS  порог задержки /healthz при медленном скачивании (500)
set -euo pipefail
cd "$(dirname "$0")/.."

mode=${1:-ahci}
case $mode in
    ahci) export DISK=out/content.img RAMDISK= source_name="AHCI disk" ;;
    ramdisk) export DISK= RAMDISK=out/content.img source_name=ramdisk ;;
    *) echo "использование: $0 [ahci|ramdisk]" >&2; exit 2 ;;
esac
MAX_HEALTHZ_MS=${MAX_HEALTHZ_MS:-500}
source tools/qemu-server.sh
start_server "site-$mode"
grep -q "site: content from $source_name" "$log" || fail "ядро не открыло сайт с $source_name"
tmp=$(mktemp -d)
trap 'kill $qemu 2>/dev/null || true; rm -rf "$tmp"' EXIT

# check <ожидаемый код> <метод> <путь> — код ответа без нормализации пути curl.
check() {
    local code
    code=$(curl --silent --path-as-is --output /dev/null --write-out '%{http_code}' \
        --max-time 5 --request "$2" "$url$3")
    [[ $code == "$1" ]] || fail "$2 $3 вернул $code вместо $1"
}

# GET / отдаёт INDEX.HTM с типом HTML; регистр в URL не важен.
curl --silent --fail --max-time 5 --dump-header "$tmp/hdr" "$url/" >"$tmp/body" ||
    fail "GET / не ответил 200"
cmp -s "$tmp/body" site/INDEX.HTM || fail "GET / отличается от site/INDEX.HTM"
grep -qi '^content-type: text/html; charset=utf-8' "$tmp/hdr" || fail "GET /: неверный Content-Type"
curl --silent --fail --max-time 5 "$url/docs/" | cmp -s - site/DOCS/INDEX.HTM || fail "GET /docs/"
curl --silent --fail --max-time 5 --dump-header "$tmp/hdr" "$url/style.css" | cmp -s - site/STYLE.CSS ||
    fail "GET /style.css"
grep -qi '^content-type: text/css' "$tmp/hdr" || fail "/style.css: неверный Content-Type"

# HEAD: те же заголовки, без тела.
size=$(stat -c %s site/INDEX.HTM)
headers=$(curl --silent --fail --max-time 5 --head "$url/INDEX.HTM") || fail "HEAD /INDEX.HTM"
grep -qi "^content-length: $size" <<<"$headers" || fail "HEAD: Content-Length не $size"

# Валидаторы и условные запросы.
hdr() { grep -i "^$1:" "$tmp/hdr" | head -1 | cut -d' ' -f2- | tr -d '\r'; }
curl --silent --fail --max-time 5 --dump-header "$tmp/hdr" --output /dev/null "$url/" || fail "GET / для заголовков"
etag=$(hdr etag)
last_modified=$(hdr last-modified)
[[ $etag =~ ^\"[0-9a-f]+-[0-9a-f]+-[0-9a-f]+\"$ ]] || fail "ETag '$etag' не в формате \"id-size-mtime\""
expected_lm=$(LC_ALL=C TZ=GMT date -d "@$(( $(stat -c %Y site/INDEX.HTM) / 2 * 2 ))" '+%a, %d %b %Y %H:%M:%S GMT')
[[ $last_modified == "$expected_lm" ]] || fail "Last-Modified '$last_modified' вместо '$expected_lm'"
[[ $(hdr cache-control) == no-cache ]] || fail "Cache-Control не no-cache"
# cond <ожидаемый код> <заголовок запроса>
cond() {
    local out
    out=$(curl --silent --max-time 5 --output "$tmp/cond" --dump-header "$tmp/hdr" \
        --write-out '%{http_code} %{size_download}' --header "$2" "$url/")
    [[ ${out% *} == "$1" ]] || fail "GET / с '$2' вернул ${out% *} вместо $1"
    if [[ $1 == 304 ]]; then
        [[ ${out#* } == 0 ]] || fail "304 с телом (${out#* } байт)"
        [[ $(hdr etag) == "$etag" ]] || fail "304 без того же ETag"
    fi
}
cond 304 "If-None-Match: $etag"
cond 304 "If-None-Match: \"x\", W/$etag"
cond 200 "If-None-Match: \"x\""
cond 304 "If-Modified-Since: $last_modified"
cond 304 "If-Modified-Since: $(LC_ALL=C TZ=GMT date -d '+1 day' '+%a, %d %b %Y %H:%M:%S GMT')"
cond 200 "If-Modified-Since: Thu, 01 Jan 1981 00:00:00 GMT"
cond 200 "If-Modified-Since: garbage"
cmp -s "$tmp/cond" site/INDEX.HTM || fail "полный ответ после условного запроса отличается"
curl --silent --max-time 5 --head --header "If-None-Match: $etag" --output /dev/null \
    --write-out '%{http_code}' "$url/" | grep -qx 304 || fail "HEAD с совпавшим If-None-Match не 304"
etag_css=$(curl --silent --max-time 5 --head "$url/style.css" | grep -i '^etag:' | cut -d' ' -f2 | tr -d '\r')
[[ -n $etag_css && $etag_css != "$etag" ]] || fail "у разных файлов одинаковый ETag"

check 404 GET /NOPE.HTM
check 404 GET /DOCS
check 404 GET /longfilename.htm
check 400 GET /../INDEX.HTM
check 400 GET /DOCS/../INDEX.HTM
check 400 GET /a%20b
check 400 GET "/$(printf 'A/%.0s' {1..64})"
check 405 POST /INDEX.HTM
allow=$(curl --silent --max-time 5 --request DELETE --dump-header - --output /dev/null "$url/")
grep -qi '^allow: GET, HEAD' <<<"$allow" || fail "405 без заголовка Allow"

# Большой файл: SHA-256 совпадает, в том числе при трёх одновременных скачиваниях.
expected=$(sha256sum out/gen/BIG.BIN | cut -d' ' -f1)
pids=()
for i in 1 2 3; do
    curl --silent --fail --max-time 300 --output "$tmp/big$i.bin" "$url/BIG.BIN" &
    pids+=($!)
done
for pid in "${pids[@]}"; do wait "$pid" || fail "скачивание BIG.BIN"; done
for i in 1 2 3; do
    actual=$(sha256sum "$tmp/big$i.bin" | cut -d' ' -f1)
    [[ $actual == "$expected" ]] || fail "BIG.BIN, копия $i: SHA-256 не совпадает"
done

# Кэш блоков (только AHCI): BIG.BIN (8 МиБ) целиком в кэше, повторное
# скачивание не читает диск; одновременные промахи объединяются.
cache_note=
if [[ $mode == ahci ]]; then
    [[ $(metric cache_capacity) -gt 0 ]] || fail "кэш блоков не создан"
    fetches=$(metric cache_fetches)
    curl --silent --fail --max-time 300 --output "$tmp/big4.bin" "$url/BIG.BIN" || fail "повторное скачивание BIG.BIN"
    cmp -s "$tmp/big4.bin" out/gen/BIG.BIN || fail "BIG.BIN из кэша отличается"
    [[ $(metric cache_fetches) == "$fetches" ]] ||
        fail "повторное скачивание BIG.BIN читало диск: cache_fetches $fetches → $(metric cache_fetches)"
    cache_note="cache_hits=$(metric cache_hits) cache_misses=$(metric cache_misses)"
    cache_note+=" cache_coalesced=$(metric cache_coalesced) cache_fetches=$(metric cache_fetches)"
else
    [[ $(metric cache_capacity) == 0 ]] || fail "для ramdisk кэш не нужен"
fi

# Медленное скачивание BIG.BIN и отзывчивость /healthz: чтения диска идут синхронно.
curl --silent --fail --limit-rate 256K --output /dev/null "$url/BIG.BIN" &
slow=$!
sleep 3
max_ms=0
for ((i = 0; i < 20; i++)); do
    t=$(curl --silent --show-error --fail --max-time 2 --output /dev/null \
        --write-out '%{time_total}' "$url/healthz") || fail "/healthz не ответил во время скачивания"
    ms=$(awk -v t="$t" 'BEGIN { printf "%d", t * 1000 }')
    ((ms > max_ms)) && max_ms=$ms
    sleep 0.2
done
kill -0 $slow 2>/dev/null || fail "медленное скачивание закончилось раньше замера"
kill $slow
wait $slow 2>/dev/null || true
((max_ms <= MAX_HEALTHZ_MS)) || fail "/healthz отвечал до $max_ms мс (порог $MAX_HEALTHZ_MS)"
sleep 1

# Метрики запросов: каждый запрос в гистограмме и в одном классе ответа.
# Все значения из одного ответа /metrics: каждый запрос к нему сам меняет счётчики.
snapshot=$(curl --silent --fail --max-time 5 "$url/metrics") || fail "/metrics"
m() { awk -v name="$1" '$1 == name { print $2 }' <<<"$snapshot"; }
classes=$(( $(m req_1xx) + $(m req_2xx) + $(m req_3xx) + $(m req_4xx) + $(m req_5xx) ))
requests=$(m req_duration_us_count)
[[ $requests -gt 0 && $requests == "$classes" ]] || fail "req_duration_us_count=$requests, ответов по классам $classes"
for c in 2 3 4; do [[ $(m req_${c}xx) -gt 0 ]] || fail "req_${c}xx = 0"; done
[[ $(m req_5xx) == 0 ]] || fail "req_5xx не 0"
req_note="requests=$requests"

res_open=$(metric res_open)
[[ $res_open == 0 ]] || fail "res_open=$res_open после завершения и обрыва скачиваний"
[[ $(metric disk_errors) == 0 ]] || fail "disk_errors не 0"
echo "ok   site ($mode): страницы, HEAD, ETag/Last-Modified/304, 400/404/405, BIG.BIN x3 совпадает, healthz до $max_ms мс," \
    "disk_reads=$(metric disk_reads) disk_read_us_max=$(metric disk_read_us_max) $req_note $cache_note"
