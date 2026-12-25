#!/usr/bin/env bash
# Сроки ответа из манифеста и длинные датаграммы (manifests/long-answers.toml)
# в QEMU (адреса запросов разные: одинаковые кэш ответов ставит в очередь):
#   - proxy_read_timeout = "120s": ответ через 90 с доходит по HTTP, HTTPS и
#     HTTP/2 — ни общий срок (30 с), ни простой терминатора TLS (75 с) его
#     не обрывают; программа видит свой срок в X-WSOS-Deadline;
#   - поток событий, молчавший 85 с, не обрывается и по HTTPS;
#   - сервер без своего срока: 504 через 31 с;
#   - программа, занятая одним запросом 85 с (срок блока 120 с), не сочтена
#     зависшей по пробе здоровья: ответ доходит;
#   - экземпляры после этого не в карантине и не перезапущены;
#   - датаграмма UDP длиннее MTU: программа получает EMSGSIZE, а не успех;
#     наибольшая допустимая (1472 байта) доходит.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip long-answers: нет $BUN"; exit 0; }
tls_bin=$(tools/tls-rs.sh) || { (($? == 3)) || { echo "FAIL long-answers: userland/tls-rs не собирается"; exit 1; }; echo "skip long-answers: зависимости tls-rs не в кэше cargo"; exit 0; }
rootfs=$(BUN=$BUN TLS_BIN=$tls_bin ROOTFS=${WSOS_TARGET_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/target}/rootfs-tls tools/bun-rootfs.sh)
source tools/qemu-server.sh
secrets=out/test-long-answers-secrets
rm -rf "$secrets"
mkdir -p "$secrets/tls"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=long.test \
    -addext subjectAltName=DNS:long.test,DNS:plain.test,DNS:busy.test -keyout "$secrets/tls/key.pem" -out "$secrets/tls/cert.pem" 2>/dev/null
export ROOTFS=$rootfs SECRETS=$secrets MANIFEST=manifests/long-answers.toml MEMORY=2G CPU=max TIMEOUT=600 APP_PORT=80 TLS_PORT=443
start_server long-answers
trap 'rm -rf "$secrets"; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
http=$((HOST_PORT + 2)) https=$((HOST_PORT + 3))
ask() { # ask СХЕМА ИМЯ ПУТЬ [ключи curl]
    local port=$http
    [[ $1 == https ]] && port=$https
    curl --silent --insecure --max-time 150 --resolve "$2:$port:127.0.0.1" "${@:4}" "$1://$2:$port$3" || true
}
for ((i = 0; i < 180; i++)); do
    [[ $(ask https plain.test /work?ms=1 --max-time 5 -o /dev/null -w '%{http_code}') == 200 ]] && break
    sleep 1
done
for (( ; i < 180; i++)); do
    [[ $(ask http busy.test /work?ms=1 --max-time 5 -o /dev/null -w '%{http_code}') == 200 ]] && break
    sleep 1
done
((i < 180)) || fail "приложение не отвечает: $(tail -3 "$log")"

failed=0
bad() { echo "FAIL long-answers: $*"; failed=1; }

now=$(date +%s)
deadline=$(ask http long.test /headers | python3 -c 'import json,sys; print(int(json.load(sys.stdin)["x-wsos-deadline"]) // 1000)')
((deadline - now > 100 && deadline - now < 140)) || bad "X-WSOS-Deadline через $((deadline - now)) с, а не через 120"

work=$(mktemp -d)
form='%{http_code} %{time_total} %{http_version}'
ask http plain.test /work?ms=60000 -o /dev/null -w "$form" >"$work/plain" &
ask http long.test "/work?ms=90000&n=1" -o /dev/null -w "$form" >"$work/http" &
ask https long.test "/work?ms=90000&n=2" --http1.1 -o /dev/null -w "$form" >"$work/https" &
ask https long.test "/work?ms=90000&n=3" --http2 -o /dev/null -w "$form" >"$work/h2" &
ask https long.test "/sse?gap=85&n=2" --http1.1 >"$work/sse-https" &
ask https long.test "/sse?gap=85&n=2" --http2 >"$work/sse-h2" &
ask http busy.test "/cpu?ms=85000" -o /dev/null -w "$form" >"$work/busy" &
wait $(jobs -p | grep -vx "$qemu")
echo "     $(cd "$work" && for f in plain busy http https h2; do echo "$f: $(cat $f);"; done | tr '\n' ' ')"
for f in http https h2; do
    read -r code _ <"$work/$f" || true
    [[ $code == 200 ]] && echo "ok   $f: ответ через 90 с" || bad "$f: ответ через 90 с — $(cat "$work/$f")"
done
read -r code _ <"$work/busy" || true
[[ $code == 200 ]] && echo "ok   busy: ответ через 85 с вычислений" || bad "busy: $(cat "$work/busy")"
for f in https h2; do
    events=$(grep -c '^data:' "$work/sse-$f" || true)
    ((events == 2)) && echo "ok   $f: событие после 85 с тишины" || bad "$f: событий $events из 2 (85 с тишины)"
done
read -r code secs _ <"$work/plain" || true
if [[ $code == 504 ]] && python3 -c 'import sys; sys.exit(not 30 <= float(sys.argv[1]) < 45)' "$secs"; then
    echo "ok   без своего срока: 504 через $secs с"
else
    bad "без своего срока: $code через $secs с"
fi
rm -rf "$work"
log_settled
for p in app busy; do
    starts=$(grep -ac "$p: started\|$p\[[0-9]*\]: started" "$log" || true)
    ((starts == 1)) || bad "$p: запусков $starts: $(grep -a "$p: \|$p\[" "$log" | tail -3)"
done

python3 -I - "$http" "$((HOST_PORT + 7))" <<'PY' || bad "датаграммы"
import http.client, socket, sys
port, peer = int(sys.argv[1]), int(sys.argv[2])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", peer))
s.settimeout(3)
def sizes(host, sizes):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    c.request("GET", f"/datagram?host={host}&port={peer}&sizes={sizes}", headers={"Host": "plain.test"})
    return dict(l.split(" ", 1) for l in c.getresponse().read().decode().splitlines())
told = sizes("10.0.2.2", "100,1472,1473,9000,40000")
got = []
try:
    while True:
        got.append(len(s.recv(65536)))
except TimeoutError:
    pass
print(f"     наружу: {told}, дошло {got}")
own = sizes("127.0.0.1", "1472,1473")
print(f"     себе: {own}")
ok = (told["100"] == told["1472"] == "sent" and sorted(got) == [100, 1472]
      and all(told[n] == "EMSGSIZE" for n in ("1473", "9000", "40000")) and own["1473"] == "EMSGSIZE")
sys.exit(0 if ok else 1)
PY
((failed)) && fail "сроки и датаграммы"
echo "ok   датаграммы длиннее MTU: EMSGSIZE, 1472 байта доходят"
echo "ok   long-answers"
