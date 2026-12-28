#!/usr/bin/env bash
# Входная точка ядра (kernel/src/gateway.rs, этап 3) в QEMU: Bun
# (userland/js/load.js) слушает 127.0.0.1:3000, внешний порт 3000 обслуживает
# ядро. Проверки — сырыми соединениями (tools/gateway-probe.py):
#   - адрес клиента приходит программе в X-Forwarded-For, подделка клиента
#     отбрасывается; hop-by-hop заголовки не доходят;
#   - неоднозначные запросы (Content-Length с Transfer-Encoding, два
#     Content-Length, голый LF, абсолютный URI) — 400, длинный заголовок — 431;
#   - тело chunked и Content-Length доходят целиком (SHA-256), ответ chunked
#     доходит целиком, два запроса в одном пакете — два ответа;
#   - 56 молчащих клиентов (начало заголовка и тишина) занимают обработчики, а
#     честные запросы проходят раньше тайм-аута заголовков: молчащие дольше
#     секунды уступают место ждущим (conn_evicted);
#   - соединения с программой переиспользуются и для POST с телом; повтор,
#     когда программа закрыла свободное соединение (userland/c/upclose.c);
#   - туннели WebSocket заняли все 16 мест: новый — 503, а после 30 с
#     молчания вытесняет дольше всех молчащий (gw_websocket_evicted);
#   - Bun завершается — 502, автомат от одного адреса не открывается (С9);
#   - негодный Host — 400, HTTP/1.0 без Host доходит как localhost;
#   - исключение в обработчике — 500 без стека и исходника (NODE_ENV);
#   - /.wsos/healthz отвечает сама входная точка: 200, без программы — 503 (С13);
#   - /.wsos/alive — 200 и без программы: ОС жива, менять машину незачем.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip gateway: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
source tools/qemu-server.sh
# 32 обработчика: молчащие с одного адреса (не больше 48 соединений) должны
# занять их все, иначе вытеснение не проверить.
export ROOTFS=$rootfs MEMORY=2G CPU=max TIMEOUT=300 WSOS_GATEWAY_CONNS=32
# Предел к программе — 8: очередь контура образуется при десятке
# одновременных запросов (проверка ушедших из очереди).
# Профиль — настоящий: с `unrestricted` канал после запроса с телом закрывается.
mkdir -p out
manifest=out/test-gateway.toml
cat >"$manifest" <<'TOML'
gateway_limit_max = 8

[program.app]
command = ["/bin/bun", "/app/load.js"]
profile = "bun"
port = 3000
TOML
APP_PORT=3000 MANIFEST=$manifest start_server gateway
app_port=$((HOST_PORT + 2))
for ((i = 0; i < 120; i++)); do
    curl --silent --fail --max-time 5 "http://127.0.0.1:$app_port/" >/dev/null && break
    sleep 1
done
log_has "gateway: port 3000" || fail "входная точка не запущена"
log_has "listening on port 3000 (.*behind the gateway)" || fail "Bun не за входной точкой"
# С13: здоровье машины — во входной точке, без программы.
health=$(curl --silent --max-time 5 --write-out ' %{http_code}' "http://127.0.0.1:$app_port/.wsos/healthz")
[[ $health == "ok"$'\n'" 200" ]] || fail "/.wsos/healthz во входной точке: «$health»"
# Необработанное исключение: ни текста ошибки, ни строк исходника наружу.
body=$(curl --silent --max-time 10 --write-out ' %{http_code}' "http://127.0.0.1:$app_port/throw")
[[ $body == *" 500" ]] || fail "исключение в обработчике: ${body:0:300}"
grep -qi "secret detail\|load.js\|<html" <<<"$body" && fail "исключение в обработчике показано посетителю: ${body:0:300}"
# Ответ программы больше канала в 32 КиБ: канал растёт, и тело цело — с
# известной длиной и потоком.
body_sum() { curl --silent --fail --max-time 20 "http://127.0.0.1:$app_port$1" | { tee >(wc -c >&3) | sha256sum; } 3>&1 | sort; }
(($(metric pipe_grown) == 0)) || fail "канал вырос до больших ответов"
for path in /blob/64 /chunked/64 /blob/1024 /chunked/1024; do
    kib=${path##*/}
    want=$(body_sum "/asset/$kib")
    [[ $want == *$((kib * 1024))* ]] || fail "/asset/$kib: $want"
    got=$(body_sum "$path")
    [[ $got == "$want" ]] || fail "$path: $got вместо $want"
done
(($(metric pipe_grown) > 0)) || fail "канал программы не вырос под ответ в 64 КиБ"
python3 -I tools/gateway-probe.py 127.0.0.1 "$app_port" "$url/metrics" 16 || fail "проверки входной точки"
# Обработчик соединения — новая задача: CPU 0 не ждёт, пока она не начата,
# иначе каждое новое соединение ждало бы тика таймера.
overslept=$(metric tasks_overslept)
[[ $overslept == 0 ]] || fail "новые задачи ждали, пока CPU 0 был без дела: $overslept"
evicted=$(metric conn_evicted)
((evicted > 0)) || fail "медленные клиенты не вытеснялись (conn_evicted=$evicted)"
curl --silent --fail --max-time 10 "$url/healthz" >/dev/null || fail "/healthz в конце"
breaker=$(metric gw_rejected_breaker)
# Программа завершилась (порт не слушает) — мониторинг видит 503.
code=$(curl --silent --output /dev/null --max-time 5 --write-out '%{http_code}' "http://127.0.0.1:$app_port/.wsos/healthz")
[[ $code == 503 ]] || fail "/.wsos/healthz без программы: $code"
alive=$(curl --silent --max-time 5 --write-out ' %{http_code}' "http://127.0.0.1:$app_port/.wsos/alive")
[[ $alive == "ok"$'\n'" 200" ]] || fail "/.wsos/alive без программы: «$alive»"
echo "ok   gateway: запросов $(metric gw_requests), отказов разбора $(metric gw_rejected), вытеснено $evicted, ошибок апстрима $(metric gw_upstream_errors), отказов автомата $breaker"
kill $qemu; wait $qemu 2>/dev/null || true

# Повтор на новом соединении, когда программа закрыла свободное
# (userland/c/upclose.c, glibc этой системы): POST, из которого программа не
# прочла ни байта, повторяется и доходит один раз; прочитанный POST — 502 без
# повтора; GET повторяется всегда.
grootfs=${WSOS_TARGET_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/target}/rootfs-upclose
rm -rf "$grootfs"
mkdir -p "$grootfs/bin" "$grootfs/lib/x86_64-linux-gnu" "$grootfs/lib64"
gcc -O2 -o "$grootfs/bin/upclose" userland/c/upclose.c
cp -L /lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 /lib/x86_64-linux-gnu/libc.so.6 "$grootfs/lib/x86_64-linux-gnu/"
ln -s /lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 "$grootfs/lib64/ld-linux-x86-64.so.2"
export ROOTFS=$grootfs
APP_PORT=3000 WSOS_INIT=/bin/upclose start_server gateway-retry
for ((i = 0; i < 60; i++)); do
    curl --silent --fail --max-time 5 "http://127.0.0.1:$app_port/" >/dev/null && break
    sleep 1
done
python3 -I - 127.0.0.1 "$app_port" <<'PY' || fail "повтор на новом соединении"
import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
def request(raw):
    s = socket.create_connection((host, port), timeout=20)
    s.sendall(raw)
    data = b""
    while chunk := s.recv(4096):
        data += chunk
    s.close()
    head, _, body = data.partition(b"\r\n\r\n")
    return int(head.split()[1]), body
def get(path):
    return request(b"GET %s HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n" % path)
def post(path, body):
    return request(b"POST %s HTTP/1.1\r\nHost: t\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % (path, len(body)) + body)
steps = [
    ("GET /hold", get(b"/hold"), (200, b"hold\n")),
    ("POST, программа не прочла", post(b"/a", b"abc"), (200, b"POST 3\n")),
    ("POST дошёл один раз", get(b"/count"), (200, b"posts 1\n")),
    ("GET /drop", get(b"/drop"), (200, b"drop\n")),
    ("POST, программа прочла и закрыла", post(b"/b", b"xy")[:1], (502,)),
    ("прочитанный POST не повторён", get(b"/count"), (200, b"posts 2\n")),
    ("GET /drop", get(b"/drop"), (200, b"drop\n")),
    ("GET, программа прочла и закрыла", get(b"/c"), (200, b"GET 0\n")),
]
bad = [f"{name}: {got} вместо {want}" for name, got, want in steps if got != want]
for b in bad:
    print("FAIL gateway-retry:", b)
sys.exit(1 if bad else 0)
PY
retried=$(metric gw_upstream_retried)
((retried == 2)) || fail "повторов $retried вместо 2"
echo "ok   gateway-retry: непрочитанный POST повторён и дошёл один раз, прочитанный — 502 без повтора, GET повторён (gw_upstream_retried=$retried)"
