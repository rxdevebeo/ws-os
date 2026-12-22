#!/usr/bin/env bash
# WordPress на SQLite: `php -S`, FrankenPHP обычным режимом и в режиме worker —
# на одинаковых машинах QEMU (ядра, память, четыре исполнителя PHP у каждого).
# Без KVM числа ничего не значат. Нужны tools/fetch-php.sh и
# tools/fetch-frankenphp.sh. Итог — out/bench-php.txt.
#   SMP=2 MEMORY=3G PAGES=300   PROFILE=release (по умолчанию)
set -euo pipefail
cd "$(dirname "$0")/../.."
[[ -w /dev/kvm ]] || { echo "нет /dev/kvm: замер не имеет смысла" >&2; exit 3; }
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
built=${WSOS_TARGET_DIR:-$cache/target}
export SMP=${SMP:-2} MEMORY=${MEMORY:-3G} PROFILE=${PROFILE:-release} CPU=${CPU:-max} APP_PORT=3000 TIMEOUT=300 WSOS_RESTART=1
pages=${PAGES:-300}
mkdir -p out
result=out/bench-php.txt
echo "SMP=$SMP MEMORY=$MEMORY PROFILE=$PROFILE, страниц $pages, $(sed -n 's/^model name.*: //p' /proc/cpuinfo | head -1)" >"$result"

manifest() { # ВИД — программа web на порту 3000
    echo 'volume = true'
    echo '[program.web]'
    case $1 in
    php) echo 'command = ["/bin/php", "-d", "max_execution_time=20", "-S", "127.0.0.1:{PORT}", "-t", "/app/wordpress", "/app/wordpress/router.php"]
profile = "php"
instances = 4
memory_mib = 320' ;;
    *) local rules=wordpress
        [[ $1 != worker ]] || rules=wordpress-worker
        echo 'command = ["/bin/frankenphp", "run", "--config", "/etc/frankenphp/Caddyfile"]
profile = "frankenphp"
memory_mib = 1280'
        # Для worker — четыре потока сверх одного обычного (вход, админка).
        echo "env = [\"OPENSSL_CONF=/etc/ssl/openssl.cnf\", \"SITE=/app/wordpress\", \"RULES=/etc/frankenphp/$rules.caddy\", \"THREADS=$([[ $1 == worker ]] && echo 5 || echo 4)\", \"WORKERS=4\"]" ;;
    esac
    echo 'file_locks = true
port = 3000
health = "/healthz"
seal = true'
}
# load СОЕДИНЕНИЙ — страниц в секунду, медиана и p99 в мс; ошибок быть не должно
load() {
    python3 -I - "$app" "$1" "$pages" <<'Q'
import concurrent.futures, http.client, sys, time, urllib.parse
url, conns, pages = urllib.parse.urlparse(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
# Сменились настройки сайта — поток worker один раз отвечает 307 на тот же
# адрес. Как браузер, запрос повторяется, а задержка страницы — общая.
def one(i):
    t = time.monotonic()
    for _ in range(5):
        c = http.client.HTTPConnection(url.hostname, url.port, timeout=120)
        c.request("GET", f"/?x={i}")
        r = c.getresponse()
        size = len(r.read())
        c.close()
        if r.status != 307:
            break
    if r.status != 200 or size < 10000:
        sys.exit(f"код {r.status}, {size} байт")
    return (time.monotonic() - t) * 1000
with concurrent.futures.ThreadPoolExecutor(8) as pool:
    list(pool.map(one, range(40)))
with concurrent.futures.ThreadPoolExecutor(conns) as pool:
    start = time.monotonic()
    ms = sorted(pool.map(one, range(1000, 1000 + pages)))
    took = time.monotonic() - start
print(f"{pages / took:.1f} стр/с, p50 {ms[pages // 2]:.0f} мс, p99 {ms[pages * 99 // 100]:.0f} мс")
Q
}
site=$(tools/frankenphp/wordpress.sh "$cache/bench-php/wordpress")
for kind in ${KINDS:-php classic worker}; do
    (
        if [[ $kind == php ]]; then
            ROOTFS=$(PHP_APP=$site ROOTFS=$built/rootfs-bench-php tools/php-rootfs.sh)
        else
            ROOTFS=$(PHP_APP=$site ROOTFS=$built/rootfs-bench-frankenphp tools/frankenphp-rootfs.sh)
        fi
        export ROOTFS MANIFEST=out/bench-php-$kind.toml DATA_DISK=out/bench-php-$kind-data.img
        manifest "$kind" >"$MANIFEST"
        rm -f "$DATA_DISK"
        truncate -s 512M "$DATA_DISK"
        source tools/qemu-server.sh
        app=http://127.0.0.1:$((HOST_PORT + 2))
        start_server "bench-php-$kind"
        for ((i = 0; i < 120; i++)); do curl -sf -o /dev/null --max-time 5 "$app/healthz" && break; sleep 1; done
        python3 -I tools/php/site.py "$app" >/dev/null || fail "$kind: установка"
        for conns in 1 8; do
            line=$(load "$conns") || fail "$kind, соединений $conns: страница с ошибкой"
            echo "$kind, соединений $conns: $line" | tee -a "$result"
        done
        echo "$kind, память программ: $(($(metric user_pages) / 256)) МиБ" | tee -a "$result"
        [[ $(metric user_syscall_denied) == 0 ]] || fail "$kind: вызовы вне профиля"
        kill "$qemu"
        wait "$qemu" 2>/dev/null || true
    )
done
