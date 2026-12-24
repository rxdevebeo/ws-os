#!/usr/bin/env bash
# Залп соединений к своему порту больше очереди приёма (userland/c/connect-burst.c)
# в QEMU: отвечают все, а те, кому не хватило места, не ждут секунду до
# следующего SYN.
#   MS  предел лучшего залпа, мс (по умолчанию 900: меньше первого обычного повтора)
# Ядро — выпускное: отладочное само тратит на 50 соединений больше двух секунд.
set -euo pipefail
cd "$(dirname "$0")/.."
export PROFILE=${PROFILE:-release}
source tools/qemu-server.sh
mkdir -p out
work=$(mktemp -d out/test-connect-burst.XXXXXX)
root=$work/root
mkdir -p "$root/bin"
gcc -Wall -Wextra -Werror -O2 -static userland/c/connect-burst.c -o "$root/bin/connect-burst"
cat >"$work/manifest.toml" <<'EOF'
[program.connect-burst]
command = ["/bin/connect-burst"]
profile = "unrestricted"
kernel_heap_kib = 32768
restart = false
EOF
ROOTFS=$root MANIFEST=$work/manifest.toml start_server connect-burst
trap 'kill ${qemu:-} 2>/dev/null || true; wait ${qemu:-} 2>/dev/null || true; rm -rf -- "$work"' EXIT
log_has 'connect-burst\[[0-9]*\]: exited' 120 || fail "программа не закончила: $(grep -a 'BURST' "$log" | tail -3)"
log_has 'BURST best' || fail "$(grep -a 'BURST' "$log" | tail -3)"
grep -ao 'BURST round.*' "$log" | tr -d '\r'
best=$(grep -ao 'BURST best [0-9]*' "$log" | awk '{ print $3 }')
((best < ${MS:-900})) || fail "лучший залп — $best мс: соединения ждут обычного повтора SYN"
echo "ok   connect-burst: 50 соединений к своему порту с очередью меньше — за $best мс"
