#!/usr/bin/env bash
# Докачка больших загрузок (userland/js/uploads.js, протокол tus) в QEMU:
#   - обрыв связи посреди части: принятое остаётся, HEAD называет место;
#   - питание пропало: подтверждённое на диске, загрузка продолжается;
#   - второе соединение с тем же файлом вытесняет зависшее первое;
#   - чужую загрузку нельзя ни увидеть, ни дописать, ни удалить;
#   - не то место, лишние байты, слишком длинный файл и одиннадцатая начатая
#     загрузка отклоняются;
#   - целый файл совпадает с исходным, часть удалена.
# С KVM готовый файл переезжает в /files, как у пользователя; без KVM он лежит в
# /db/done.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip resume: нет $BUN"; exit 0; }
source tools/qemu-server.sh
mkdir -p out
work=$(mktemp -d out/test-resume.XXXXXX)
truncate -s 256M "$work/db.img"
truncate -s 256M "$work/files.img"
truncate -s 160M "$work/data.img" # том меньше 128 МиБ не создаётся и занял бы диск /files
export DISK= RELEASE_DISK= DATA_DISK=
volume=false
if [[ ${WSOS_QEMU_ACCEL:-auto} != tcg && -w /dev/kvm ]]; then
    where="files = true"
    volume=true
    export DATA_BUS=scsi DATA_DISK=$work/data.img MACHINE=q35 STORE_DISKS="$work/files.img
$work/db.img"
else
    where='env = ["UPLOADS_DONE=/db/done"]'
    export FILES_DISK=$work/db.img
fi
cat >"$work/manifest.toml" <<TOML
volume = $volume

[program.app]
command = ["/bin/bun", "/app/uploads.js"]
profile = "bun"
port = 3000
db = true
db_mib = 200
$where
TOML
ROOTFS=$(BUN=$BUN tools/bun-rootfs.sh)
export ROOTFS PROFILE=${PROFILE:-release} MANIFEST=$work/manifest.toml MEMORY=${MEMORY:-2G} CPU=max APP_PORT=3000
export TIMEOUT=${TIMEOUT:-900}
up() {
    start_server resume "$@"
    for ((i = 0; i < 120; i++)); do
        curl --silent --fail --max-time 5 "http://127.0.0.1:$((HOST_PORT + 2))/healthz" >/dev/null 2>&1 && return
        sleep 1
    done
    fail "программа не отвечает: $(grep -a 'apps:' "$log" | tail -4)"
}
client() {
    python3 -I - "$((HOST_PORT + 2))" "$work" "$1" <<'PY' || fail "$1"
import hashlib, http.client, os, random, socket, sys, time
port, work, step = int(sys.argv[1]), sys.argv[2], sys.argv[3]
SIZE = 6 << 20
DATA = random.Random(7).randbytes(SIZE)
bad = []

def check(what, got, want=True):
    print(("ok   " if got == want else "FAIL ") + what + ("" if got == want else f": {got}, ждали {want}"))
    if got != want:
        bad.append(what)

def ask(method, path, user="ann", body=None, **headers):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=120)
    named = {k.replace("_", "-"): str(v) for k, v in headers.items()}
    if user:
        named["Cookie"] = f"user={user}"
    c.request(method, path, body, named)
    r = c.getresponse()
    data = r.read()
    c.close()
    return r.status, r.headers, data

def patch(path, at, data, user="ann"):
    return ask("PATCH", path, user, data, Upload_Offset=at, Content_Type="application/offset+octet-stream")

def hang(path, at, promised, data):
    """Часть обещана, пришло меньше; соединение остаётся открытым."""
    s = socket.create_connection(("127.0.0.1", port), timeout=120)
    s.sendall(f"PATCH {path} HTTP/1.1\r\nHost: x\r\nCookie: user=ann\r\nUpload-Offset: {at}\r\n"
              f"Content-Type: application/offset+octet-stream\r\nContent-Length: {promised}\r\n\r\n".encode() + data)
    return s

def offset(path):
    status, headers, _ = ask("HEAD", path)
    return int(headers["Upload-Offset"]) if status == 200 else -status

def grown(path, least):
    """Ждёт, пока дойдёт хоть `least` байт: HEAD останавливает запись, поэтому спрашивается один раз."""
    time.sleep(3)
    at = offset(path)
    return at if least <= at else -1

if step == "обрыв":
    check("без входа — 401", ask("POST", "/uploads", None, Upload_Length=5)[0], 401)
    check("слишком длинный файл — 413", ask("POST", "/uploads", Upload_Length=3 << 30)[0], 413)
    status, headers, _ = ask("POST", "/uploads", Upload_Length=SIZE)
    check("загрузка начата", status, 201)
    path = headers["Location"]
    check("первая часть", patch(path, 0, DATA[:1 << 20])[0], 204)
    s = hang(path, 1 << 20, 4 << 20, DATA[1 << 20:2 << 20])
    time.sleep(3)
    s.close()
    at = grown(path, 1 << 20)
    check(f"после обрыва место названо: {at}", 1 << 20 < at <= 2 << 20)
    s = hang(path, at, 3 << 20, DATA[at:at + 500000])
    fresh = grown(path, at + 1)
    check(f"зависшее соединение вытеснено: {fresh}", at < fresh <= at + 500000)
    check("дописано после вытеснения", patch(path, fresh, DATA[fresh:fresh + 700000])[0], 204)
    s.close()
    at = offset(path)
    check("место сходится", at, fresh + 700000)
    check("не то место — 409", patch(path, at - 1, b"x")[0], 409)
    check("лишние байты — 413", patch(path, at, bytes(SIZE - at + 1))[0], 413)
    check("чужая: не видна", ask("HEAD", path, "bob")[0], 404)
    check("чужая: не дописать", patch(path, at, b"x", "bob")[0], 404)
    check("чужая: не удалить", ask("DELETE", path, "bob")[0], 404)
    check("недописанный файл не отдаётся", ask("GET", path)[0], 404)
    many = [ask("POST", "/uploads", "eve", Upload_Length=9) for _ in range(11)]
    check("одиннадцатая начатая — 429", [m[0] for m in many], [201] * 10 + [429])
    check("удалена своя", ask("DELETE", many[0][1]["Location"], "eve")[0], 204)
    check("место освободилось", ask("POST", "/uploads", "eve", Upload_Length=9)[0], 201)
    with open(work + "/left", "w") as f:
        f.write(f"{path} {offset(path)}")
else:
    path, before = open(work + "/left").read().split()
    at = offset(path)
    check(f"после пропажи питания место прежнее: {at}", at, int(before))
    while at < SIZE:
        status, headers, _ = patch(path, at, DATA[at:at + (2 << 20)])
        if status != 204:
            check("часть после пропажи питания", status, 204)
            break
        at = int(headers["Upload-Offset"])
    status, _, body = ask("GET", path)
    same = hashlib.sha256(body).digest() == hashlib.sha256(DATA).digest()
    check("файл целиком и без изменений", (status, same), (200, True))
    check("HEAD готового", offset(path), SIZE)
    check("дописать готовый нельзя", patch(path, SIZE, b"x")[0], 409)
    check("чужой готовый не отдаётся", ask("GET", path, "bob")[0], 404)
    status, headers, _ = ask("POST", "/uploads", Upload_Length=0)
    check("пустой файл", (status, ask("GET", headers["Location"])[::2]), (201, (200, b"")))
sys.exit(bool(bad))
PY
}
up
client обрыв
kill -9 "$qemu"
wait "$qemu" 2>/dev/null || true
up out/test-resume.img
client продолжение
log_lacks "EXCEPTION\|panicked" || fail "ошибка в логе ядра"
echo "ok   resume: загрузка пережила обрыв связи и пропажу питания"
kill "$qemu" 2>/dev/null || true
wait "$qemu" 2>/dev/null || true
rm -rf -- "$work"
