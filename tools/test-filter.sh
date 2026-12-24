#!/usr/bin/env bash
# Этап 5 в QEMU (manifests/filter.toml):
#   - белые списки портов: хост (10.0.2.2) проходит на 8080 и порт app, а до
#     порта closed (allow 192.0.2.0/24) его кадры не доходят — ни ответа, ни
#     RST (rx_filtered);
#   - UDP извне доходит только на эфемерные порты (ответы клиентским
#     сокетам), постоянный порт программы молчит;
#   - решения по адресам в /sys/wsos/bans: сигнал «неудачный вход» от
#     приложения об адресе, с которого запросов не было, не учитывается
#     (аудит 2026-12-14, п. 2.4; учёт — tools/test-proxies.sh), решения
#     приложению запрещены (EACCES), консоль SSH — ban/unban/bans;
#     доверенный шлюз QEMU решениям не подлежит;
#   - защищённый журнал (audit = true, секрет audit/key): записи boot,
#     manifest, ban, ssh-login, ssh-command; цепочка проверяется
#     tools/audit-verify.py, правка записи — видна.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip filter: нет $BUN"; exit 0; }
source tools/env.sh
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
keys=out/test-filter-ssh
secrets=out/test-filter-secrets
rm -rf "$keys" "$secrets"
mkdir -p "$keys" "$secrets/audit"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
audit_key=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
echo "$audit_key" >"$secrets/audit/key"

source tools/qemu-server.sh
# UDP: 5300 — постоянный порт программы, 49500 — эфемерный диапазон.
export ROOTFS=$rootfs SECRETS=$secrets MANIFEST=manifests/filter.toml MEMORY=3G CPU=max TIMEOUT=300 APP_PORT=3000 TLS_PORT=3100 UDP_PORTS="5300 49500"
start_server filter
trap 'rm -rf "$keys" "$secrets"; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
app=http://127.0.0.1:$((HOST_PORT + 2))
closed=http://127.0.0.1:$((HOST_PORT + 3))
console() {
    timeout 120 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
wait_log() {
    for ((i = 0; i < $2; i++)); do
        grep -aq "$1" "$log" && return 0
        sleep 1
    done
    return 1
}
wait_log "app\[[0-9]*\]: load app listening" 180 && wait_log "closed\[[0-9]*\]: load app listening" 60 ||
    fail "программы не запустились: $(grep -a 'app\|closed\|apps:' "$log" | tail -4)"

# Белые списки.
curl --silent --fail --max-time 10 "$app/whoami" >/dev/null || fail "порт app закрыт для хоста"
curl --silent --fail --max-time 10 "$url/metrics" >/dev/null || fail "8080 закрыт для хоста"
before=$(metric rx_filtered)
code=$(curl --silent --output /dev/null --write-out '%{http_code}' --max-time 5 "$closed/whoami" || true)
[[ $code == 000 ]] || fail "порт closed ответил хосту: $code"
after=$(metric rx_filtered)
((after > before)) || fail "rx_filtered не растёт ($before → $after)"
bans=$(curl --silent --fail --max-time 10 "$app/bans")
grep -q "^allow 3100 192.0.2.0/24$" <<<"$bans" || fail "белый список порта 3100: $bans"
grep -q "^allow 8080 10.0.2.2/32 203.0.113.0/24$" <<<"$bans" || fail "белый список 8080: $bans"
echo "ok   белые списки: хост проходит на 8080 и app, порт closed молчит (rx_filtered $before → $after)"

# UDP извне: до постоянного порта программы не доходит (белые списки и
# решения — по TCP, своих служб на UDP нет), до эфемерного — доходит
# (ответы DNS и другим исходящим запросам программ).
udp_send() {
    python3 -I -c 'import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for _ in range(5):
    s.sendto(b"ping", ("127.0.0.1", int(sys.argv[1])))' "$1"
}
udp_count() { curl --silent --fail --max-time 10 "$app/udp?port=$1&count=1"; }
for port in 5300 49500; do
    out=$(curl --silent --fail --max-time 10 "$app/udp?port=$port") || fail "/udp?port=$port"
    [[ $out == "port $port" ]] || fail "программа не заняла UDP $port: $out"
done
before=$(metric rx_filtered)
udp_send $((HOST_PORT + 5))
udp_send $((HOST_PORT + 6))
sleep 1
[[ $(udp_count 49500) == "count 5" ]] || fail "UDP на эфемерный порт 49500: $(udp_count 49500) вместо 5"
[[ $(udp_count 5300) == "count 0" ]] || fail "UDP на постоянный порт 5300 дошёл до программы: $(udp_count 5300)"
after=$(metric rx_filtered)
((after >= before + 5)) || fail "rx_filtered не растёт на UDP ($before → $after)"
echo "ok   UDP извне: на постоянный порт 5300 не доходит, на эфемерный 49500 — доходит (rx_filtered $before → $after)"

# Сигнал приложения об адресе, с которого запросов не было, не учитывается:
# скомпрометированная программа не банит чужие адреса.
for i in $(seq 60); do
    curl --silent --fail --max-time 10 "$app/bans?cmd=login-failed%20198.51.100.9" >/dev/null || fail "login-failed $i"
done
bans=$(curl --silent --fail --max-time 10 "$app/bans")
grep -q "198.51.100.9" <<<"$bans" && fail "решение по адресу без запросов: $bans"
out=$(curl --silent --fail --max-time 10 "$app/bans?cmd=ban%20198.51.100.10%2060%20hard")
[[ $out == "error EACCES"* ]] || fail "приложение приняло решение само: $out"
out=$(curl --silent --fail --max-time 10 "$app/bans?cmd=nonsense")
[[ $out == "error EINVAL"* ]] || fail "неизвестная команда: $out"
# Запись длиннее 4 КиБ — отказ: каждая строка разбирается на CPU 0.
spaces=$(printf '+%.0s' $(seq 4100))
out=$(curl --silent --fail --max-time 10 "$app/bans?cmd=login-failed+198.51.100.9${spaces:0:3000}")
[[ $out != "error "* ]] || fail "запись 3 КиБ: $out"
out=$(curl --silent --fail --max-time 10 "$app/bans?cmd=login-failed+198.51.100.9$spaces")
[[ $out == "error EINVAL"* ]] || fail "запись больше 4 КиБ принята: $out"
echo "ok   60 сигналов login-failed об адресе без запросов — без решения; решения приложению запрещены (EACCES)"

# Пороги: из манифеста и с консоли, действуют сразу.
out=$(console signals) || fail "signals: $out"
grep -q "^bad-request         600      10      40        600       3600$" <<<"$out" || fail "порог манифеста: $out"
out=$(console signal login-failed soft_at 3) || fail "signal: $out"
grep -q "in effect until reboot: no data volume" <<<"$out" || fail "signal: $out"
out=$(console signal login-failed hard_at 2) && fail "hard_at ниже soft_at принят: $out"
grep -q "hard_at must be above soft_at" <<<"$out" || fail "нет отказа: $out"
out=$(console signals) || fail "signals"
grep -q "^  login-failed soft_at 3 (manifest 10)$" <<<"$out" || fail "signals: $out"
echo "ok   пороги: hard_at bad-request из манифеста, soft_at login-failed с консоли"

# Консоль: решения, доверенный шлюз не банится.
out=$(console ban 198.51.100.20 120 hard probe) || fail "ssh ban: $out"
out=$(console bans) || fail "ssh bans"
grep -q "^ban 198.51.100.20 hard 1[0-9][0-9] probe$" <<<"$out" || fail "решение консоли: $out"
out=$(console ban 10.0.2.2 60 hard) || true
grep -q "own or trusted address" <<<"$out" || fail "доверенный шлюз забанен: $out"
console unban 198.51.100.20 >/dev/null || fail "ssh unban"
out=$(console bans)
grep -q "198.51.100.20" <<<"$out" && fail "unban не снял решение: $out"
curl --silent --fail --max-time 10 "$app/whoami" >/dev/null || fail "хост отрезан после решений"
echo "ok   консоль: ban, bans, unban; доверенный шлюз решениям не подлежит"

# Защищённый журнал.
wait_log "audit: journal on" 5 || fail "журнал не включён: $(grep -a 'audit' "$log" | head -3)"
# Лог ядра уходит в последовательный порт с задержкой: ждём последнюю запись.
wait_log "audit: [0-9]* [0-9]* [0-9]* unban " 30 || fail "нет записи unban в журнале"
python3 -I tools/audit-verify.py "$audit_key" "$log" >"$log.audit" || fail "цепочка журнала: $(cat "$log.audit")"
for kind in boot manifest ban unban ssh-login ssh-command; do
    log_has "audit: [0-9]* [0-9]* [0-9]* $kind " || fail "нет записи $kind в журнале"
done
# Решения по адресам — с хешем адреса (команды владельца пишутся как есть).
grep -aq "audit: [0-9]* [0-9]* [0-9]* ban 198\.51\." "$log" && fail "адрес в журнале открытым текстом"
python3 - "$log" "$log.tampered" <<'PY'
import sys
lines = open(sys.argv[1], encoding="utf-8", errors="replace").read().splitlines()
i = next(i for i, l in enumerate(lines) if " ssh-command " in l)
lines[i] = lines[i].replace(" ssh-command ", " ssh-command x", 1)
open(sys.argv[2], "w").write("\n".join(lines))
PY
python3 -I tools/audit-verify.py "$audit_key" "$log.tampered" >/dev/null && fail "правка записи не видна проверке"
python3 -I tools/audit-verify.py "$(python3 -c 'print("00" * 32)')" "$log" >/dev/null && fail "чужой ключ принят"
echo "ok   журнал: $(head -1 "$log.audit"); правка записи и чужой ключ — видны"

grep -q "EXCEPTION\|panicked" "$log" && fail "ошибка в логе ядра"
echo "ok   filter: rx_filtered $(metric rx_filtered), bans_active $(metric bans_active), ban_signals $(metric ban_signals)"
