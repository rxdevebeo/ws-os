#!/usr/bin/env bash
# Копия секрета, через которую ядро отдаёт его программе, не остаётся в памяти
# (kernel/src/user/copied.rs). Программа читает секрет и затирает свой буфер
# (userland/js/wipe.js), а тест ищет строки секрета в памяти машины до чтения и
# после: ни одной копии больше быть не должно. Что значение лежит в памяти и
# до чтения, — не ошибка: его держит сам раздел секретов.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip secret-wipe: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
mkdir -p out
work=$PWD/$(mktemp -d out/test-secret-wipe.XXXXXX)
mkdir -p "$work/secrets/program/app"
# Строки разные: блок кучи, занятый снова, портит часть копии, но не всю.
# Без перевода строки в конце: ядро его отрезает.
for _ in $(seq 48); do head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; echo; done | head -c -1 >"$work/secrets/program/app/marked"
source tools/qemu-server.sh
export ROOTFS=$rootfs MANIFEST=manifests/wipe.toml SECRETS=$work/secrets MEMORY=1G CPU=max TIMEOUT=300 APP_PORT=3000
start_server secret-wipe
trap 'rm -rf "$work"; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
app=http://127.0.0.1:$((HOST_PORT + 2))
for ((i = 0; i < 120; i++)); do
    curl --silent --fail --max-time 10 "$app/" >/dev/null && break
    sleep 1
done
# copies — сколько раз каждая строка секрета встречается в памяти машины.
copies() {
    qmp pmemsave "{\"val\": 0, \"size\": $((1 << 30)), \"filename\": \"$work/memory\"}" >/dev/null || fail "qmp pmemsave"
    python3 -I - "$work/memory" "$work/secrets/program/app/marked" <<'PY'
import mmap, sys
with open(sys.argv[1], "rb") as f, open(sys.argv[2], "rb") as secret:
    memory = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
    for line in secret.read().split():
        n = at = 0
        while (at := memory.find(line, at)) >= 0:
            n, at = n + 1, at + 1
        print(n)
PY
    rm -f "$work/memory"
}
copies >"$work/before"
(($(sort -n "$work/before" | head -1) > 0)) || fail "секрета в памяти нет и до чтения: снимок не тот"
size=$(wc -c <"$work/secrets/program/app/marked")
got=$(curl --silent --fail --max-time 60 "$app/read?n=20") || fail "/read"
((got == 20 * 5 * size)) || fail "прочитано $got байт вместо $((20 * 5 * size))"
copies >"$work/after"
more=$(paste "$work/before" "$work/after" | awk '$2 > $1' | wc -l)
((more == 0)) || fail "после чтения в памяти остались копии: $more строк секрета из 48"
echo "ok   secret-wipe: прочитан 100 раз, новых копий в памяти нет (до чтения — $(sort -n "$work/before" | tail -1))"
