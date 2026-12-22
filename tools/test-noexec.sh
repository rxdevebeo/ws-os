#!/usr/bin/env bash
# Запуск записанных файлов (manifests/noexec.toml), QEMU: библиотека,
# скопированная в /data и /tmp, у программы с noexec = true не загружается
# (EACCES, лог), у программы без него — загружается; JIT работает у обеих;
# `noexec free` с консоли действует сразу и без снятия.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip noexec: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
source tools/env.sh
source tools/qemu-server.sh
work=out/test-noexec
keys=$work/ssh
rm -rf "$work"
mkdir -p "$keys"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
truncate -s 160M "$work/data.img"
export WSOS_SSH_DIR=$keys ROOTFS=$rootfs MANIFEST=manifests/noexec.toml MEMORY=3G CPU=max TIMEOUT=400 \
    APP_PORT=3000 TLS_PORT=3100 DATA_DISK=$work/data.img
start_server noexec
trap 'rm -rf "$keys"; kill $qemu 2>/dev/null; wait $qemu 2>/dev/null || true' EXIT
strict=http://127.0.0.1:$((HOST_PORT + 2))
free=http://127.0.0.1:$((HOST_PORT + 3))
console() {
    timeout 120 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -i "$keys/client" wsos@127.0.0.1 "$@" </dev/null
}
get() { curl --silent --fail --max-time 30 "$1"; }
for u in "$strict" "$free"; do
    for ((i = 0; i < 180; i++)); do
        get "$u/" >/dev/null 2>&1 && break
        sleep 1
    done
done
for dir in /data /tmp; do
    out=$(get "$free/load?dir=$dir") && [[ $out == loaded ]] || fail "free, $dir: $out"
    out=$(get "$strict/load?dir=$dir") && [[ $out != loaded ]] || fail "strict, $dir: $out"
done
echo "ok   библиотека из /data и /tmp: free загружает, strict — $out"
for u in "$strict" "$free"; do
    out=$(get "$u/jit") && [[ $out == "jit "* ]] || fail "JIT: $out"
done
echo "ok   JIT работает у обеих"
sleep 1
grep -aq "strict\[[0-9]*\]: .*/data/lib1.so cannot run as code (noexec): EACCES" "$log" || fail "нет строки отказа в логе"
grep -aq "files written to /data and /tmp can run as code: free" "$log" || fail "нет предупреждения о free"
console noexec free >/dev/null || fail "noexec free с консоли"
out=$(get "$free/load?dir=/data") && [[ $out != loaded ]] || fail "после noexec free: $out"
console noexec free | grep -q "already so" || fail "повторный noexec: нет ответа, что менять нечего"
console rules | grep -q "^noexec  *strict free$" || fail "rules: $(console rules)"
echo "ok   noexec free с консоли: $out"
grep -q "EXCEPTION\|panicked" "$log" && fail "ошибка в логе ядра"
true
