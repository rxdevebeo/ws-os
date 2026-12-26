#!/usr/bin/env bash
# `wsos doctor` (cli/src/doctor.rs) на живом ядре в QEMU:
#   - здоровая машина: причин нет;
#   - программе не хватило памяти: причина и её предел названы;
#   - сломанная выкатка: падения связаны с ней, предложен откат, слова
#     программы помечены;
#   - сброс машины: запуск без остановки назван;
#   - ключ без права на лог: отчёт неполный, но он есть;
#   - архив для разбора (--save): без секретов и вывода программ.
set -euo pipefail
cd "$(dirname "$0")/.."
BUN=${BUN:-${XDG_CACHE_HOME:-$HOME/.cache}/wsos/bun-musl/bun-linux-x64-musl/bun}
[[ -x $BUN ]] || { echo "skip doctor: нет $BUN"; exit 0; }
rootfs=$(BUN=$BUN tools/bun-rootfs.sh)
source tools/env.sh
export HOST_PORT=${HOST_PORT:-19380} WSOS_RESTART=1
source tools/qemu-server.sh

work=out/test-doctor
keys=$work/ssh
secrets=$work/secrets
rm -rf "$work"
mkdir -p "$keys" "$secrets/release" "$secrets/audit" "$work/v1" "$work/v2"
for name in host_ed25519 client narrow; do ssh-keygen -q -t ed25519 -N "" -C "$name" -f "$keys/$name"; done
cp "$keys/client.pub" "$keys/authorized_keys"
export WSOS_SSH_DIR=$keys
python3 -c 'import secrets; print(secrets.token_hex(32))' >"$secrets/audit/key"
ssh-keygen -q -t ed25519 -N "" -C release -f "$work/release"
cp "$work/release.pub" "$secrets/release/ed25519.pub"
truncate -s 160M "$work/data.img"
truncate -s 400M "$work/releases.img"
cat >"$work/v1/app.js" <<'EOF2'
const kept = [];
Bun.serve({
  port: Number(process.env.PORT),
  fetch(req) {
    if (new URL(req.url).pathname === "/eat") {
      console.log("loading everything into memory");
      setInterval(() => kept.push(Buffer.alloc(16 << 20, 1)), 20);
    }
    return new Response("ok");
  },
});
EOF2
{
    cat "$work/v1/app.js"
    echo 'setTimeout(() => { console.error("cannot find the database"); process.exit(3); }, 6000);'
} >"$work/v2/app.js"
cat >"$work/m.toml" <<'EOF2'
volume = true
audit = true

[program.app]
command = ["/bin/bun", "/app/app.js"]
profile = "bun"
port = 3000
memory_mib = 400
EOF2
{ read -r base; read -r layer; } < <(tools/rootfs-layers.sh "$rootfs" "$work/v1")
export ROOTFS=$layer BASE=$base SECRETS=$secrets MANIFEST=$work/m.toml MEMORY=2G CPU=max SMP=2 TIMEOUT=600 APP_PORT=3000 \
    DATA_DISK=$work/data.img RELEASE_DISK=$work/releases.img
app=http://127.0.0.1:$((HOST_PORT + 2))
wsos() { # wsos КЛЮЧ СЛОВА…
    local key=$1
    shift
    WSOS_SSH_KEY=$keys/$key WSOS_SSH_PORT=$((HOST_PORT + 1)) WSOS_SSH_INSECURE=1 WSOS_RELEASE_KEY=$work/release \
        timeout 300 tools/wsos "$@" 2>&1
}
host=wsos@127.0.0.1
console() {
    timeout 60 ssh -F /dev/null -p "$((HOST_PORT + 1))" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none -i "$keys/client" "$host" "$@"
}
answers() {
    local end=$((SECONDS + 120))
    until curl -sf --max-time 5 "$app/" >/dev/null; do
        ((SECONDS < end)) || fail "программа не отвечает"
        sleep 1
    done
}
# told СТРОКА — есть в отчёте $out
told() { grep -qF -- "$1" <<<"$out" || fail "в отчёте нет «$1»: $out"; }
# diagnosed СТРОКА — отчёт до минуты: строка лога приходит позже события
diagnosed() {
    local i
    for i in {1..12}; do
        out=$(wsos client doctor "$host" --since 30m) || fail "doctor: $out"
        ! grep -qF -- "$1" <<<"$out" || return 0
        sleep 5
    done
    fail "в отчёте нет «$1»: $out"
}

start_server doctor
answers
out=$(wsos client doctor "$host") || fail "doctor: $out"
told "$host: "
grep -q "Likely causes" <<<"$out" && fail "причины у здоровой машины: $out"
echo "ok   здоровая машина: причин нет"

curl -s --max-time 60 "$app/eat" >/dev/null || true
diagnosed "app ran out of memory:"
told "of 400 MiB"
told "| loading everything into memory"
told "next: ssh $host budgets"
echo "ok   нехватка памяти названа"

console key add "can=status expires=1d $(cat "$keys/narrow.pub")" </dev/null >/dev/null || fail "key add"
out=$(wsos narrow doctor "$host") || fail "doctor без права на лог: $out"
told "Not checked: log"
echo "ok   ключ без права на лог: неполный отчёт"

answers
out=$(wsos client deploy "$host" --untested --live --manifest "$work/m.toml" --base "$base" --app "$work/v2") || fail "deploy: $out"
diagnosed "app exited by itself with code 3"
told "s after \"release: live: "
told "next: wsos rollback $host"
told "| cannot find the database"
told "> release: live: "
echo "ok   сломанная выкатка: падения связаны с ней, предложен откат"

console env set app DB_PASSWORD=hunter-two >/dev/null || true
sleep 3
rm -f "$work/case.tar"
out=$(wsos client doctor "$host" --save "$work/case.tar") || fail "doctor --save: $out"
told "Saved to $work/case.tar"
case=$(tar -xOf "$work/case.tar") || fail "архив не читается"
for name in report.txt log.jsonl status.json ps.json boot.txt budgets.txt; do
    grep -qx "wsos-doctor/$name" <<<"$(tar -tf "$work/case.tar")" || fail "в архиве нет $name"
done
grep -qF 'DB_PASSWORD=...' <<<"$case" || fail "в архиве нет команды env set"
grep -qF hunter-two <<<"$case" && fail "секрет в архиве"
grep -qF "cannot find the database" <<<"$case" && fail "вывод программы в архиве без --programs"
wsos client doctor "$host" --save "$work/case.tar" >/dev/null && fail "прежний архив затёрт"
echo "ok   архив для разбора: без секретов и вывода программ"

# Лог на томе — раз в несколько секунд.
sleep 15
kill -9 $qemu
wait $qemu 2>/dev/null || true
cp "$log" "$log.1"
start_server doctor
diagnosed "the machine restarted without a clean stop"
told "= the machine started"
printf '%s\n' "$out" >"$work/report"
echo "ok   сброс машины назван; отчёт — $work/report"
