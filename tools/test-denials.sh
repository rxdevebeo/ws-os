#!/usr/bin/env bash
# Отказы по программам (kernel/src/user/denials.rs) в QEMU: noisy повторяет
# запрещённое в цикле, quiet — рядом.
#   - bind на чужой порт и отказы outbound на один адрес тысячи раз — в логе
#     считаные строки;
#   - после этого видны и первый отказ noisy на новый адрес, и первый отказ
#     quiet;
#   - listen и close своего порта в цикле — не больше запаса строк;
#   - ps: счёт у каждой программы свой.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip denials: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
source tools/env.sh
source tools/qemu-server.sh
mkdir -p out
work=$(mktemp -d out/test-denials.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$work/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$work/client"
cp "$work/client.pub" "$work/authorized_keys"
export WSOS_SSH_DIR=$work
cat >"$work/manifest.toml" <<'EOF'
[program.quiet]
command = ["/bin/bun", "/app/denials.js"]
profile = "bun"
port = 3000
outbound = ["10.0.2.2:1"]

[program.noisy]
command = ["/bin/bun", "/app/denials.js"]
profile = "bun"
port = 3100
listen = ["3200"]
outbound = ["10.0.2.2:1"]
EOF
export ROOTFS=$rootfs MANIFEST=$work/manifest.toml MEMORY=2G CPU=max SMP=2 TIMEOUT=300 APP_PORT=3000 TLS_PORT=3100
# Рабочее ядро: отладочное в эмуляции не успевает 1500 listen за 30 с.
export PROFILE=${PROFILE:-release}
start_server denials
trap 'kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true; rm -rf -- "$work"' EXIT
quiet=http://127.0.0.1:$((HOST_PORT + 2))
noisy=http://127.0.0.1:$((HOST_PORT + 3))
console() {
    timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$work/client" wsos@127.0.0.1 "$@" </dev/null
}
for url in "$quiet" "$noisy"; do
    for ((i = 0; i < 240; i++)); do
        [[ $(curl --silent --max-time 2 "$url/") == ready ]] && break
        sleep 1
    done
    ((i < 240)) || fail "$url не отвечает"
done
ask() { # что ждём в ответе, адрес
    local out
    out=$(curl --silent --max-time 110 "$2") || fail "нет ответа $2"
    [[ $out == *"$1"* ]] || fail "$2: $out вместо $1"
}
# Строки доходят до COM1 с задержкой.
lines() { sleep 1; grep -ac "$1" "$log" || true; }
ask '"EACCES":2000' "$noisy/bind?port=3000&n=2000"
n=$(lines "noisy: bind on port 3000 of another program")
((n >= 8 && n <= 20)) || fail "2000 отказов bind — $n строк"
ask '"EACCES":2000' "$noisy/connect?to=10.9.9.9:443&n=2000"
n=$(lines "noisy\[[0-9]*\]: outbound 10.9.9.9:443 is not in the manifest")
((n >= 8 && n <= 20)) || fail "2000 отказов outbound — $n строк"
ask '"EACCES":1' "$noisy/connect?to=10.8.8.8:25&n=1"
(($(lines "noisy\[[0-9]*\]: outbound 10.8.8.8:25 is not in the manifest") == 1)) || fail "новый адрес noisy скрыт её же шумом"
ask '"EACCES":1' "$quiet/connect?to=10.7.7.7:443&n=1"
(($(lines "quiet\[[0-9]*\]: outbound 10.7.7.7:443 is not in the manifest") == 1)) || fail "отказ quiet скрыт шумом соседки"
echo "ok   4000 отказов noisy — не больше 20 строк на вид; новый адрес и отказ соседки видны"
before=$(lines "port 3200")
start=$SECONDS
ask '"ok":1500' "$noisy/listen?n=1500"
n=$(($(lines "port 3200") - before))
# Запас 200 строк и 50 в секунду.
((n <= 200 + 50 * (SECONDS - start + 2) && n < 3000)) || fail "1500 listen и close за $((SECONDS - start)) с — $n строк"
echo "ok   1500 listen и close за $((SECONDS - start)) с — $n строк"
console ps >"$work/ps"
grep -q "^refused noisy: outbound 2001 port 2000" "$work/ps" || fail "ps: $(grep refused "$work/ps")"
grep -q "^refused quiet: outbound 1$" "$work/ps" || fail "ps: $(grep refused "$work/ps")"
echo "ok   ps: счёт отказов у каждой программы свой"
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
true
