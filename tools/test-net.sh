#!/usr/bin/env bash
# Автоматическая проверка этапа 2 в QEMU: virtio-net, TCP и HTTP.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/qemu-server.sh
start_server net

body=$(curl --silent --show-error --fail --max-time 5 "$url/healthz") || fail "/healthz не ответил 200"
[[ $body == ok ]] || fail "/healthz вернул «$body»"

accepted=$(metric conn_accepted)
[[ ${accepted:-0} -ge 1 ]] || fail "в /metrics нет conn_accepted"

code=$(curl --silent --output /dev/null --write-out '%{http_code}' --max-time 5 "$url/nope")
[[ $code == 404 ]] || fail "/nope вернул $code вместо 404"

# Слоты освобождаются: запросов больше, чем слотов.
for ((i = 0; i < 20; i++)); do
    curl --silent --fail --max-time 5 --output /dev/null "$url/healthz" || fail "запрос $i к /healthz"
done

# Спящее CPU 0 будит кадр, а не тик таймера: иначе под слабой нагрузкой ядро
# крутилось бы вместо сна. Прерывание есть у virtio-net 1.0; у старого
# интерфейса и других карт в QEMU его нет.
if [[ -z ${NIC:-} && -z ${VIRTIO_LEGACY:-} ]]; then
    grep -aq "MSI-X wakes an idle CPU" "$log" || fail "virtio-net без MSI-X"
    before=$(metric net_irqs)
    woken=0
    # Не каждый раз: кадр мог застать CPU 0 за работой, а на занятом
    # компьютере эмуляция работает почти всё время.
    for ((i = 0; i < 100 && woken < 5; i++)); do
        curl --silent --fail --max-time 5 --output /dev/null "$url/healthz" || fail "запрос $i после паузы"
        sleep 0.05
        ((i % 10 < 9)) || woken=$(($(metric net_irqs) - before))
    done
    ((woken >= 5)) || fail "карта разбудила CPU 0 $woken раз за $i запросов с паузами"
    echo "ok   net: прерываний карты за $i запросов: $woken"
fi

# Keep-alive: HTTP/1.0 с `Connection: keep-alive` (ab -k) и HTTP/1.1 —
# второй запрос идёт по тому же соединению (curl: num_connects 0).
for v in --http1.0 --http1.1; do
    connects=$(curl --silent --fail --max-time 5 $v -H 'Connection: keep-alive' -o /dev/null -o /dev/null \
        --write-out '%{num_connects} ' "$url/" "$url/") || fail "$v keep-alive: запрос не прошёл"
    [[ $connects == "1 0 " ]] || fail "$v keep-alive: соединения $connects, ждали «1 0»"
done
# `close` в списке закрывает соединение и после HTTP/1.1.
connects=$(curl --silent --fail --max-time 5 -H 'Connection: foo, close' -o /dev/null -o /dev/null \
    --write-out '%{num_connects} ' "$url/" "$url/") || fail "Connection: foo, close: запрос не прошёл"
[[ $connects == "1 1 " ]] || fail "Connection: foo, close: соединения $connects, ждали «1 1»"
# Соединений keep-alive вдвое больше обработчиков (ab -k -c 16): занявшие
# уступают обработчик ждущим (`Connection: close` после кванта), каждое
# соединение получает ответы, ни один запрос не теряется. Соединения
# открываются с шагом 20 мс: 16 SYN разом заняли бы весь пул (8 + 8) в
# SynReceived, и защита от SYN-флуда (`evict_half_open`) сбросила бы половину.
python3 - "$HOST_PORT" <<'PY' || fail "keep-alive сверх числа обработчиков"
import socket, sys, threading, time
port, conns, seconds = int(sys.argv[1]), 16, 6
done = [0] * conns
errors = []
def client(k):
    time.sleep(k * 0.02)
    deadline = time.time() + seconds
    s = None
    while time.time() < deadline:
        try:
            if s is None:
                s = socket.create_connection(("127.0.0.1", port), timeout=10)
            s.sendall(b"GET /healthz HTTP/1.0\r\nConnection: Keep-Alive\r\n\r\n")
            data = b""
            while b"\r\n\r\n" not in data:
                d = s.recv(4096)
                if not d:
                    raise ConnectionError("closed before response")
                data += d
            head, body = data.split(b"\r\n\r\n", 1)
            lines = head.decode().split("\r\n")
            if " 200" not in lines[0]:
                raise ValueError(lines[0])
            n = next(int(l.split(":")[1]) for l in lines if l.lower().startswith("content-length:"))
            while len(body) < n:
                body += s.recv(4096)
            done[k] += 1
            if any(l.lower() == "connection: close" for l in lines):
                s.close()
                s = None
        except Exception as e:
            errors.append(f"{k}: {e!r}")
            if s:
                s.close()
            s = None
threads = [threading.Thread(target=client, args=(k,)) for k in range(conns)]
for t in threads: t.start()
for t in threads: t.join()
print("keep-alive x16:", sum(done), "ответов, меньше всего у соединения:", min(done), "ошибок:", len(errors))
if errors:
    print(errors[:5])
sys.exit(0 if not errors and min(done) > 0 else 1)
PY
# Запрос, который не разобрался: 400 с общим текстом, без примет реализации
# (vendor/README.md, picoserve).
bad=$(python3 -I - "${url#http://}" <<'PY'
import socket, sys
host, port = sys.argv[1].rsplit(":", 1)
s = socket.create_connection((host, int(port)), timeout=10)
s.sendall(b"GET / HTTP/1.1\r\nNoColonHere\r\n\r\n")
data = b""
while True:
    chunk = s.recv(4096)
    if not chunk:
        break
    data += chunk
print(data.decode(errors="replace"))
PY
) || fail "запрос без двоеточия в заголовке: нет ответа"
grep -q "^HTTP/1.1 400" <<<"$bad" || fail "запрос без двоеточия: не 400: $bad"
grep -q "^bad request" <<<"$bad" || fail "запрос без двоеточия: тело не «bad request»: $bad"
grep -qi "colon\|picoserve" <<<"$bad" && fail "в ответе на плохой запрос — примета реализации: $bad"
echo "ok   плохой запрос: 400 «bad request»"
echo "ok   net"
