#!/usr/bin/env bash
# Сброс соединения собеседником (userland/c/tcp-reset.c) в QEMU: чтение, запись,
# MSG_PEEK, SO_ERROR и poll отвечают то же, что в Linux. Главное — оборванный
# поток не похож на законченный: ECONNRESET, а не 0 байт.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/env.sh
source tools/qemu-server.sh
port=$((HOST_PORT + 50))
mkdir -p out
work=$(mktemp -d out/test-tcp-reset.XXXXXX)
peer=
cleanup() {
    kill $peer ${qemu:-} 2>/dev/null || true
    wait $peer ${qemu:-} 2>/dev/null || true
    rm -rf -- "$work"
}
trap cleanup EXIT
root=$work/root
mkdir -p "$root/bin"
gcc -Wall -Wextra -Werror -D_GNU_SOURCE -O2 -static userland/c/tcp-reset.c -o "$root/bin/tcp-reset"

python3 -I - "$port" <<'PY' >"$work/peer" 2>&1 &
import socket, struct, sys, threading, time
def serve(c):
    mode = c.recv(1)
    if mode == b"f":
        c.sendall(b"whole")
    else:
        if mode == b"d":
            c.sendall(b"partial")
            time.sleep(0.5)
        c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    c.close()
listener = socket.create_server(("127.0.0.1", int(sys.argv[1])))
print("ready", flush=True)
while True:
    threading.Thread(target=serve, args=(listener.accept()[0],), daemon=True).start()
PY
peer=$!
for ((i = 0; i < 50; i++)); do
    grep -q ready "$work/peer" && break
    sleep .1
done
grep -q ready "$work/peer" || { echo "FAIL tcp-reset: собеседник не запустился: $(cat "$work/peer")"; exit 1; }
"$root/bin/tcp-reset" 127.0.0.1 "$port" >"$work/linux"
grep -q "^RESET done" "$work/linux" || { cat "$work/linux"; echo "FAIL tcp-reset: на Linux не дошло до конца"; exit 1; }

cat >"$work/manifest.toml" <<EOF
[program.tcp-reset]
command = ["/bin/tcp-reset", "10.0.2.2", "$port"]
profile = "unrestricted"
outbound = ["10.0.2.2:$port"]
restart = false
EOF
ROOTFS=$root MANIFEST=$work/manifest.toml start_server tcp-reset
trap cleanup EXIT # start_server ставит свою ловушку
log_has 'tcp-reset\[[0-9]*\]: exited' 60 || fail "программа не закончила: $(grep -a 'tcp-reset' "$log" | tail -3)"
log_has 'tcp-reset\[[0-9]*\]: RESET done' || fail "программа не дошла до конца: $(grep -a 'tcp-reset' "$log" | tail -3)"
tr -d '\r' <"$log" | sed -n 's/.*tcp-reset\[[0-9]*\]: RESET/RESET/p' >"$work/wsos"
diff "$work/linux" "$work/wsos" || fail "ответы Linux (<) и WS-OS (>) различаются"
echo "ok   tcp-reset: после сброса соединения программа видит то же, что в Linux ($(wc -l <"$work/linux") ответов)"
