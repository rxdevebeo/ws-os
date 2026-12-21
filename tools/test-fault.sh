#!/usr/bin/env bash
# Ошибка чтения диска посреди ответа: ядро с фичей disk-fault-test ломает чтение
# файлов длиннее 2 МиБ после 1 МиБ. Заголовки уже отправлены, поэтому сервер
# должен сбросить соединение сразу, а не оставить клиента ждать остаток.
set -euo pipefail
cd "$(dirname "$0")/.."
export FEATURES=disk-fault-test
source tools/qemu-server.sh
start_server fault
tmp=$(mktemp -d)
trap 'kill $qemu 2>/dev/null || true; rm -rf "$tmp"' EXIT

start=$(date +%s%N)
rc=0
curl --silent --max-time 20 --output "$tmp/big" "$url/BIG.BIN" || rc=$?
elapsed=$(( ($(date +%s%N) - start) / 1000000 ))
got=$(stat -c %s "$tmp/big")
[[ $rc != 0 ]] || fail "скачивание BIG.BIN завершилось успешно, ожидался обрыв"
[[ $rc != 28 ]] || fail "клиент ждал до тайм-аута ($elapsed мс): соединение не сброшено"
((got < 2 * 1024 * 1024)) || fail "получено $got байт, ожидался обрыв после ~1 МиБ"
cmp -s "$tmp/big" <(head -c "$got" out/gen/BIG.BIN) || fail "полученная часть не совпадает с началом BIG.BIN"

# Маленькие файлы читаются, сервер жив, ресурсы освобождены.
curl --silent --fail --max-time 5 "$url/" | cmp -s - site/INDEX.HTM || fail "GET / после ошибки"
sleep 1
[[ $(metric disk_errors) == 1 ]] || fail "disk_errors=$(metric disk_errors), ожидалось 1"
[[ $(metric res_open) == 0 ]] || fail "res_open=$(metric res_open) после ошибки"
[[ $(metric conn_active) == 1 ]] || fail "conn_active=$(metric conn_active) после ошибки"
echo "ok   fault: обрыв после $got байт за $elapsed мс (curl $rc), disk_errors=1, ресурсы освобождены"
