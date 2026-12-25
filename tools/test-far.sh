#!/usr/bin/env bash
# Дальний клиент в QEMU: между ним и машиной — посредник с задержкой, время пути
# туда и обратно 150 мс.
#   - загрузка 8 МиБ по HTTP/2 идёт не медленнее 1,5 МиБ/с: с окном потока по
#     умолчанию протокола (64 КиБ) выходило 0,4 МиБ/с при любой машине;
#   - поток stdin команды SSH (`release set`, `volume import`) — так же: окно
#     канала было 64 КиБ;
#   - кэш ответов без ключа cache_mib — от памяти машины: набор в 40 МиБ
#     второй раз отдаётся из него (с 16 МиБ на любой машине — нет).
#   tools/test-far.sh
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip far: нет $BUN"; exit 0; }
tls_bin=$(tools/tls-rs.sh) || { (($? == 3)) || { echo "FAIL far: userland/tls-rs не собирается"; exit 1; }; echo "skip far: зависимости tls-rs не в кэше cargo"; exit 0; }
source tools/env.sh
mkdir -p out
rootfs=$(BUN=$BUN TLS_BIN=$tls_bin ROOTFS=${WSOS_TARGET_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/target}/rootfs-tls tools/bun-rootfs.sh)
work=$(mktemp -d out/test-far.XXXXXX)
mkdir -p "$work/secrets/tls" "$work/keys"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=wsos.test \
    -addext subjectAltName=DNS:wsos.test -keyout "$work/secrets/tls/key.pem" -out "$work/secrets/tls/cert.pem" 2>/dev/null
for k in host_ed25519 client; do ssh-keygen -q -t ed25519 -N "" -f "$work/keys/$k"; done
cp "$work/keys/client.pub" "$work/keys/authorized_keys"
truncate -s 1G "$work/data.img"
export WSOS_SSH_DIR=$work/keys SECRETS=$work/secrets ROOTFS=$rootfs MANIFEST=manifests/far.toml DATA_DISK=$work/data.img
export MEMORY=${MEMORY:-4G} PROFILE=${PROFILE:-release} CPU=max TIMEOUT=600 APP_PORT=3000 TLS_PORT=443
source tools/qemu-server.sh
start_server far
trap 'kill $qemu 2>/dev/null; wait $qemu 2>/dev/null || true; rm -rf "${work:?}"' EXIT
app=$((HOST_PORT + 2)) tls=$((HOST_PORT + 3)) ssh=$((HOST_PORT + 1))
for _ in $(seq 180); do curl -skf -o /dev/null --max-time 5 "https://127.0.0.1:$tls/" && break; sleep 1; done

python3 -I - tools "$tls" "$ssh" "$work" <<'PY' || fail "дальний клиент"
import os, runpy, subprocess, sys, time
tools, tls, ssh, work = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
proxy = runpy.run_path(f"{tools}/h2-bench.py")["delay_proxy"]
MIB, SIZE, ONE_WAY = 1 << 20, 8, 0.075
with open(f"{work}/body", "wb") as f:
    f.write(os.urandom(SIZE * MIB))
# Архив оборван намеренно: данные прочитаны, том не тронут, машина не
# перезагружается.
subprocess.run(["tar", "-cf", f"{work}/all.tar", "-C", work, "body"], check=True)
with open(f"{work}/all.tar", "rb") as f, open(f"{work}/cut.tar", "wb") as g:
    g.write(f.read()[: SIZE * MIB - 100_000])

def h2(port):
    r = subprocess.run(["curl", "-sk", "--http2", "--max-time", "120", "-X", "POST", "-H", "Expect:", "--data-binary", f"@{work}/body",
                        "-w", " %{http_code} %{http_version}", f"https://127.0.0.1:{port}/sink"], capture_output=True, text=True)
    return r.stdout.split()[-2:] == ["200", "2"], r.stdout[-200:]

def stdin(port):
    with open(f"{work}/cut.tar", "rb") as f:
        r = subprocess.run(["ssh", "-F", "/dev/null", "-p", str(port), "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                            "-o", "LogLevel=ERROR", "-i", f"{work}/keys/client", "wsos@127.0.0.1", "volume", "import", "--replace"],
                           stdin=f, capture_output=True, text=True, timeout=120)
    return r.returncode != 0 and "cut" in (r.stdout + r.stderr).lower() or "trunc" in (r.stdout + r.stderr).lower(), (r.stdout + r.stderr)[-300:]

failed = 0
for name, port, run in (("HTTP/2", tls, h2), ("stdin SSH", ssh, stdin)):
    took = []
    for p in (port, proxy(("127.0.0.1", port), ONE_WAY)):
        t = time.monotonic()
        good, why = run(p)
        took.append(time.monotonic() - t)
        if not good:
            failed = 1
            print(f"FAIL far: {name}: {why}")
    ok = took[1] < SIZE / 1.5 + took[0]
    failed |= not ok
    print("ok  " if ok else "FAIL", f"far: {name}: {SIZE} МиБ рядом за {took[0]:.1f} с, при 150 мс за {took[1]:.1f} с")
sys.exit(failed)
PY

budget=$(grep -a -o "response cache: [0-9]* MiB" "$log" | tail -1)
python3 -I - "$app" "$budget" <<'PY' || fail "кэш ответов"
import http.client, sys
port, budget, hits = int(sys.argv[1]), sys.argv[2], []
c = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
for turn in range(3):
    hit = 0
    for i in range(80):
        c.request("GET", f"/cached?ttl=600&size=524000&k=far{i}")
        r = c.getresponse()
        r.read()
        hit += (r.getheader("X-Cache") or "").startswith("hit")
    hits.append(hit)
ok = hits[-1] >= 76
print("ok  " if ok else "FAIL", f"far: {budget}, набор 40 МиБ: из кэша {hits} из 80")
sys.exit(not ok)
PY
log_lacks "panicked at" || fail "ядро упало"
