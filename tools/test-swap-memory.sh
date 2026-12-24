#!/usr/bin/env bash
# Подмена выпуска, когда памяти на два поколения нет (kernel/src/swap.rs,
# make_room) в QEMU: Bun, instances = 3, каждый занимает больше 300 МиБ, у машины
# 2 ГиБ.
#   - deploy --live под нагрузкой: предупреждение, все ответы 200, после —
#     три экземпляра новой версии;
#   - release rollback под нагрузкой — так же, три экземпляра прежней;
#   - выпуск, который не встаёт: прежний снова работает тремя экземплярами;
#   - ни одного отказа в памяти.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip swap-memory: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
export HOST_PORT=${HOST_PORT:-18420}
source tools/env.sh
source tools/qemu-server.sh

work=out/test-swap-memory
keys=$work/ssh
secrets=$work/secrets
rm -rf "$work"
mkdir -p "$keys" "$secrets/release"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-host -f "$keys/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -C wsos-test-client -f "$keys/client"
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
ssh-keygen -q -t ed25519 -N "" -C release -f "$work/release"
cp "$work/release.pub" "$secrets/release/ed25519.pub"
truncate -s 160M "$work/data.img"
truncate -s 400M "$work/releases.img"

app() { # app ВЕРСИЯ → каталог
    local d=$work/app-$1
    mkdir -p "$d"
    cat >"$d/app.js" <<EOF
const hoard = new Uint8Array(320 << 20).fill(1);
if ("$1" === "broken") process.exit(1);
Bun.serve({
  port: Number(process.env.PORT),
  fetch: () => new Response("$1 " + process.env.WSOS_INSTANCE + " " + hoard[7]),
});
EOF
    echo "$d"
}
cat >"$work/m.toml" <<'EOF'
volume = true
gateway_rate_per_ip = 1000000
gateway_burst_per_ip = 2000000
gateway_conns_per_ip = 64

[program.app]
command = ["/bin/bun", "/app/app.js"]
profile = "bun"
port = 3000
instances = 3
memory_mib = 450
EOF
{ read -r base; read -r layer; } < <(tools/rootfs-layers.sh "$rootfs" "$(app v1)")
export ROOTFS=$layer BASE=$base SECRETS=$secrets MANIFEST=$work/m.toml MEMORY=2G CPU=max SMP=2 TIMEOUT=600 APP_PORT=3000 \
    DATA_DISK=$work/data.img RELEASE_DISK=$work/releases.img
trap 'rm -rf "$keys"; kill $qemu 2>/dev/null || true; wait $qemu 2>/dev/null || true' EXIT
app_url=http://127.0.0.1:$((HOST_PORT + 2))
ssh_opts=(-F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
    -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -i "$keys/client")
console() { timeout 300 ssh "${ssh_opts[@]}" wsos@127.0.0.1 "$@"; }
slow=1
[[ ${WSOS_QEMU_ACCEL:-auto} != tcg && -w /dev/kvm ]] || slow=8
deploy() {
    WSOS_SSH_KEY=$keys/client WSOS_SSH_PORT=$((HOST_PORT + 1)) WSOS_SSH_INSECURE=1 WSOS_RELEASE_KEY=$work/release \
        tools/wsos deploy wsos@127.0.0.1 --untested --manifest "$work/m.toml" --base "$base" --app "$(app "$1")" --live 2>&1
}
all_three() { # все три экземпляра версии $1 отвечают, другой версии нет
    local seen=
    for ((i = 0; i < 30 * slow; i++)); do
        seen=$(for _ in $(seq 12); do curl --silent --max-time 10 "$app_url/" || true; echo; done | sort -u | paste -sd,)
        [[ $seen == "$1 0 1,$1 1 1,$1 2 1" ]] && return 0
        sleep 1
    done
    fail "$2: отвечают: $seen"
}
under_load() {
    python3 -I - "$app_url" "$@" <<'EOF'
import collections, subprocess, sys, threading, time, urllib.request, urllib.error
app, cmd = sys.argv[1], sys.argv[2:]
codes = collections.Counter()
stop = threading.Event()
def run():
    while not stop.is_set():
        try:
            with urllib.request.urlopen(app + "/", timeout=60) as r:
                codes[r.status] += 1
        except urllib.error.HTTPError as e:
            codes[e.code] += 1
        except Exception as e:
            codes[type(e).__name__] += 1
threads = [threading.Thread(target=run) for _ in range(6)]
for t in threads: t.start()
time.sleep(1)
out = subprocess.run(cmd, capture_output=True, text=True, stdin=subprocess.DEVNULL)
time.sleep(1)
stop.set()
for t in threads: t.join()
print(out.stdout + out.stderr)
print(f"RESULT rc {out.returncode} codes {dict(codes)}")
EOF
}
only_200() { grep -Eq "^RESULT rc 0 codes \{200: [0-9]+\}$" <<<"$1"; }

start_server swap-memory
for ((i = 0; i < 120 * slow; i++)); do
    curl --silent --fail --max-time 5 "$app_url/" >/dev/null && break
    sleep 1
done
all_three v1 "образ"
export work keys base HOST_PORT
export -f deploy app
short() { grep -ac "swap: WARNING: not enough memory for two releases" "$log" || true; }
out=$(under_load bash -c 'deploy v2')
grep -q "not enough memory for two releases at once" <<<"$out" || fail "нет предупреждения о памяти: $out
$(grep -a 'swap:' "$log" | tail -5)"
only_200 "$out" || fail "под нагрузкой не все ответы 200: $(grep '^RESULT' <<<"$out")"
all_three v2 "после подмены"
[[ $(short) == 1 ]] || fail "предупреждений в логе: $(short)"
echo "ok   подмена по одному экземпляру: $(grep '^RESULT' <<<"$out")"

out=$(under_load timeout 300 ssh "${ssh_opts[@]}" wsos@127.0.0.1 release rollback)
grep -q "back to the previous release without a reboot" <<<"$out" || fail "rollback: $out"
only_200 "$out" || fail "откат: не все ответы 200: $(grep '^RESULT' <<<"$out")"
all_three v1 "после отката"
[[ $(short) == 2 ]] || fail "откат не экономил память"
echo "ok   откат по одному экземпляру: $(grep '^RESULT' <<<"$out")"

out=$(deploy broken) && fail "падающий выпуск подменён: $out"
grep -q "the release is cancelled, the running one keeps serving" <<<"$out" || fail "broken: $out"
all_three v1 "после неудачи"
! grep -a "is still open after the stop" "$log" || fail "порт остановленного экземпляра не закрылся"
echo "ok   неудачная подмена: прежний снова работает тремя экземплярами"
grep -aq "out of memory\|no memory\|EXCEPTION\|panicked" "$log" && fail "отказ в памяти: $(grep -a 'out of memory\|no memory\|EXCEPTION\|panicked' "$log" | head -3)"
echo "ok   swap-memory"
