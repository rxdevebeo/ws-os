#!/usr/bin/env bash
# Проверяет общий резерв физических кадров в гостевой машине с 128 МиБ.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/qemu-server.sh
mkdir -p out
work=$(mktemp -d out/test-frame-reserve.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
root=$work/root
mkdir -p "$root/bin"
gcc -Wall -Wextra -Werror -O2 -static userland/c/frame-reserve.c -o "$root/bin/frame-reserve"
cat >"$work/manifest.toml" <<'EOF'
[program.frame-reserve]
command = ["/bin/frame-reserve"]
profile = "unrestricted"
memory_mib = 256
restart = false
EOF

(
    export ROOTFS=$root MANIFEST=$work/manifest.toml MEMORY=128M SMP=1
    export DISK= DATA_DISK= RELEASE_DISK=
    start_server frame-reserve
    for ((i = 0; i < 45; ++i)); do
        grep -q 'frame-reserve\[[0-9]*\]: exited with code' "$log" && break
        kill -0 "$qemu" 2>/dev/null || fail "QEMU завершился"
        sleep 1
    done
    grep -q 'frame-reserve\[[0-9]*\]: exited with code 0' "$log" ||
        fail "проверка резерва в приложении не прошла"
    curl --silent --fail --max-time 5 "$url/healthz" >/dev/null ||
        fail "/healthz после отказа в кадрах"
    refused=$(metric frames_reserve_refused)
    [[ $refused =~ ^[1-9][0-9]*$ && $(metric user_memory_denied) == 0 && $(program_pages) == 0 ]] ||
        fail "отказ по резерву или возврат страниц не отражены в метриках"
    grep -o 'frame reserve: [0-9]* bytes free at refusal' "$log"
    echo 'ok   frame reserve: отказ по резерву, /healthz под нагрузкой и повторное выделение'
)
