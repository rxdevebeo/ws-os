#!/usr/bin/env bash
# Одни и те же тесты системных вызовов LTP на Linux и в WS-OS
# (tools/ltp-build.sh, tools/ltp/): тест, который прошёл на Linux, должен
# пройти и в WS-OS; известные расхождения с причинами — tools/ltp/expected.txt.
# На Linux — в своих пространствах имён (unshare), без прав на систему.
set -euo pipefail
cd "$(dirname "$0")/.."
bin=$(tools/ltp-build.sh 2>/dev/null) || { echo "skip ltp: сборка LTP не удалась"; exit 0; }
source tools/qemu-server.sh
mkdir -p out
work=$(mktemp -d out/test-ltp.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
root=$work/root
mkdir -p "$root/bin" "$root/etc" "$root/lib/x86_64-linux-gnu" "$root/lib64"
cp "$bin" "$root/bin/ltp"
ldd "$bin" | awk '$3 ~ /^\// { print $3 }' | while read -r lib; do cp -L "$lib" "$root/lib/x86_64-linux-gnu/"; done
cp -L /lib64/ld-linux-x86-64.so.2 "$root/lib64/"
printf 'root:x:0:0:root:/:/bin/false\nnobody:x:65534:65534:nobody:/:/bin/false\n' >"$root/etc/passwd"
printf 'root:x:0:\nnogroup:x:65534:\n' >"$root/etc/group"
mapfile -t tests < <("$bin" --list)

linux=out/test-ltp-linux.log
export KCONFIG_SKIP_CHECK=1
mkdir "$work/linux"
printf '%s\n' "${tests[@]}" | (cd "$work/linux" && xargs -P 8 -I{} sh -c \
    'timeout -k 2 45 unshare -Urmpf --mount-proc --kill-child "$0" "$1" >"$1.log" 2>&1 </dev/null || true' "$bin" {})
for t in "${tests[@]}"; do cat "$work/linux/$t.log"; done >"$linux"

cat >"$work/manifest.toml" <<'EOT'
volume = true

[job.ltp]
command = ["/bin/ltp", "--next"]
profile = "unrestricted"
file_locks = true
console = true
timeout_s = 45
env = ["TMPDIR=/tmp", "KCONFIG_SKIP_CHECK=1"]
EOT
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$work/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$work/client"
cp "$work/client.pub" "$work/authorized_keys"
export WSOS_SSH_DIR=$work
truncate -s 256M "$work/data.img"
export ROOTFS=$root MANIFEST=$work/manifest.toml MEMORY=1G CPU=max TIMEOUT=120 DATA_DISK=$work/data.img
start_server ltp
trap 'kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true; rm -rf -- "$work"' EXIT
console() {
    timeout 90 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$work/client" wsos@127.0.0.1 "$@" </dev/null
}
# Запас: под нагрузкой часть запусков по SSH срывается, а без него последний
# тест обрывался на середине.
for ((i = 0; i < 2 * ${#tests[@]} + 30; i++)); do
    ! grep -aq LTP-END "$log" || break
    console run ltp >/dev/null 2>&1 || true
    kill -0 "$qemu" 2>/dev/null || fail "ядро упало на тесте $(grep -ao 'LTP-BEGIN .*' "$log" | tail -1)"
done
log_lacks "panic:\|EXCEPTION" || fail "ошибка ядра"
log_has LTP-END || fail "прогон не закончен: $(grep -ao 'LTP-BEGIN .*' "$log" | tail -1)"
# Итоги — из журнала на томе. Порт получает долю времени CPU 0, а здесь ядро
# одно и тесты занимают его подолгу: порт отставал и пропускал старые строки.
wsos=out/test-ltp-wsos.log
timeout 300 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$work/client" wsos@127.0.0.1 \
    log --since 12h </dev/null >"$wsos" || fail "журнал не прочитан"
begun=$(grep -ao 'LTP-BEGIN .*' "$wsos" | sort -u | wc -l)
((begun == ${#tests[@]})) || fail "в журнале $begun тестов из ${#tests[@]}: $wsos"
python3 -I tools/ltp/compare.py "$linux" "$wsos" tools/ltp/expected.txt || fail "расхождения с Linux"
echo "ok   LTP: расхождения с Linux — только известные"
