#!/usr/bin/env bash
# Программа принимает запрос и рвёт соединение без ответа, раз за разом
# (входная точка — 502). QEMU, четыре процессора:
#   - после серии отказов входная точка мягко перезапускает экземпляр, и он
#     снова отвечает;
#   - ядро при этом цело: процесс входной точки сообщает об отказах с любого
#     процессора, а перезапуск начинает CPU 0 (раньше — паника ядра, и
#     программа могла перезагрузить машину);
#   - сосед отвечает всё это время.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip bad-answers: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
source tools/env.sh
source tools/qemu-server.sh

work=out/test-bad-answers
rm -rf "$work"
mkdir -p "$work/app"
cat >"$work/app/app.js" <<'EOF'
import net from "node:net";
const answer = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nCache-Control: no-store\r\n\r\nfine";
net.createServer((s) => {
  s.on("error", () => {});
  s.on("data", (d) => (d.toString().startsWith("GET /bad") ? s.destroy() : s.write(answer)));
}).listen(Number(process.env.PORT), "127.0.0.1", () => console.log("listening"));
EOF
cat >"$work/m.toml" <<'EOF'
[program.app]
command = ["/bin/bun", "/app/app.js"]
profile = "bun"
port = 3000

[program.near]
command = ["/bin/bun", "/app/app.js"]
profile = "bun"
port = 3010
EOF
{ read -r base; read -r layer; } < <(tools/rootfs-layers.sh "$rootfs" "$work/app")
export ROOTFS=$layer BASE=$base MANIFEST=$work/m.toml MEMORY=2G CPU=max SMP=4 TIMEOUT=300 APP_PORT=3000 TLS_PORT=3010
start_server bad-answers
app=http://127.0.0.1:$((HOST_PORT + 2))
near=http://127.0.0.1:$((HOST_PORT + 3))
code() { curl --silent --output /dev/null --max-time 20 --write-out '%{http_code}' "$1" || true; }
until_ok() { # until_ok СЕКУНДЫ URL
    for ((i = 0; i < $1; i++)); do
        [[ $(code "$2") == 200 ]] && return 0
        kill -0 "$qemu" 2>/dev/null || return 1
        sleep 1
    done
    return 1
}
alive() {
    ! grep -a "panic" "$log" | head -3 | grep . || fail "паника ядра"
    kill -0 "$qemu" 2>/dev/null || fail "машина перезагрузилась"
}
until_ok 180 "$app/" || fail "программа не отвечает: $(code "$app/")"
until_ok 60 "$near/" || fail "сосед не отвечает"

restarts() { grep -ac "app: gateway errors (502-504) again after quarantine: restarting" "$log" || true; }
for round in 1 2 3; do
    for ((n = 0; n < 40; n++)); do
        c=$(code "$app/bad")
        [[ $c != 200 ]] || fail "/bad ответил 200"
        alive
        (($(restarts) >= round)) && break
    done
    (($(restarts) >= round)) || fail "нет перезапуска после $n отказов (последний ответ $c)"
    [[ $(code "$near/") == 200 ]] || { alive; fail "сосед не отвечает во время перезапуска"; }
    until_ok 90 "$app/" || { alive; fail "программа не вернулась после перезапуска"; }
done
alive
echo "ok   три серии ответов 502: экземпляр каждый раз перезапущен и отвечает, ядро цело, сосед работал"
