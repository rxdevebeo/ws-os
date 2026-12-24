#!/usr/bin/env bash
# `wsos drill` (cli/src/drill.rs) в QEMU: учебное восстановление копии.
#   - «сервер» — машина wsos dev: приложение держит базу SQLite в /db и файл
#     в /data и достаёт до соседа по сети; копии снимают wsos backup (со
#     служебными файлами) и db export;
#   - исправная копия: приложение отвечает её данными, наружу хода нет,
#     данных на этом компьютере не остаётся;
#   - копия, в которой вместо базы другой файл: код 1, причина названа;
#   - пока на месте не все копии, программа не работает;
#   - сервер после этого тот же.
# DRILL_FILES=1 — у приложения есть и /files, её копия тоже участвует.
# Порты хоста — со сдвигом PORT_OFFSET (по умолчанию 22000) и до +900.
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/log.sh
source tools/env.sh
repo=$PWD
off=${PORT_OFFSET:-22000}
work=$repo/out/test-drill
files=${DRILL_FILES:-}
export WANT="corner shop: 2${files:+, logo}"
log=$work/server.log
rm -rf "$work"
mkdir -p "$work/proj" "$work/peer"
url=http://127.0.0.1:$((3000 + off))
peer=$((off + 900))
pids=()
cleanup() {
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    wait 2>/dev/null || true
}
trap cleanup EXIT
fail() {
    echo "FAIL drill: $*, логи: $work"
    exit 1
}

cat >"$work/proj/server.js" <<EOF
import { Database } from "bun:sqlite";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
const files = existsSync("/files");
if (files && existsSync("/data/name") !== existsSync("/files/logo")) writeFileSync("/data/half", "");
Bun.serve({
  port: 3000,
  async fetch(req) {
    const path = new URL(req.url).pathname;
    if (path === "/fill") {
      const db = new Database("/db/shop.db");
      db.run("create table orders (what text)");
      db.run("insert into orders values ('tea'), ('salt')");
      db.close();
      writeFileSync("/data/name", "corner shop");
      if (files) writeFileSync("/files/logo", "logo");
      return new Response("filled");
    }
    if (path === "/orders") {
      const db = new Database("/db/shop.db", { create: false, readwrite: true });
      const n = db.query("select count(*) as n from orders").get().n;
      db.close();
      if (existsSync("/data/half")) return new Response("started on a half of the data", { status: 500 });
      const logo = files ? ", " + readFileSync("/files/logo", "utf8") : "";
      return new Response(readFileSync("/data/name", "utf8") + ": " + n + logo);
    }
    if (path === "/out") {
      return fetch("http://10.0.2.2:$peer/", { signal: AbortSignal.timeout(5000) })
        .then(() => new Response("reached"), () => new Response("no way"));
    }
    return new Response(existsSync("/data/name") ? "ready" : "empty");
  },
});
EOF
cat >"$work/proj/wsos.toml" <<EOF
volume = true

[program.app]
command = ["/bin/bun", "/app/server.js"]
profile = "bun"
file_locks = true
port = 3000
db = true${files:+
files = true}
outbound = ["10.0.2.2:$peer"]
EOF
cat >"$work/verify.sh" <<'EOF'
#!/bin/sh
got=$(curl -s --max-time 20 "$WSOS_URL")
[ "$got" = "$WANT" ] || { echo "orders: $got" >&2; exit 1; }
got=$(curl -s --max-time 20 "${WSOS_URL%/orders}/out")
[ "$got" = "no way" ] || { echo "out: $got" >&2; exit 1; }
EOF
chmod +x "$work/verify.sh"
python3 -I -m http.server "$peer" --bind 127.0.0.1 --directory "$work/peer" >"$work/peer.log" 2>&1 &
pids+=($!)

cd "$work/proj"
"$repo/tools/wsos" dev --manifest wsos.toml --port-offset "$off" --no-watch >"$log" 2>&1 &
pids+=($!)
get() { curl -sf --max-time 20 "$url$1"; }
for ((i = 0; ; i++)); do
    [[ $(get / 2>/dev/null) == empty ]] && break
    kill -0 "${pids[1]}" 2>/dev/null || fail "сервер не запустился: $(tail -5 "$log")"
    ((i < 1500)) || fail "сервер не ответил"
    sleep 1
done
[[ $(get /fill) == filled ]] || fail "данные не записаны"
[[ $(get /orders) == "$WANT" ]] || fail "сервер отвечает не то: $(get /orders)"
[[ $(get /out) == reached ]] || fail "сервер не достаёт до соседа: проверять изоляцию нечем"
export WSOS_SSH_KEY=$PWD/.wsos/keys/console_ed25519 WSOS_SSH_PORT=$((22 + off)) WSOS_SSH_INSECURE=1
"$repo/tools/wsos" backup wsos@127.0.0.1 "$work/data.tar" >"$work/backup.log" 2>&1 ||
    fail "backup: $(cat "$work/backup.log")"
console() {
    ssh -F none -p "$WSOS_SSH_PORT" -i "$WSOS_SSH_KEY" -o IdentitiesOnly=yes -o BatchMode=yes -o LogLevel=ERROR \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null wsos@127.0.0.1 "$@"
}
console db export >"$work/db.tar"
with=()
if [[ $files ]]; then
    console files export >"$work/files.tar"
    with=(--files "$work/files.tar")
fi
tar -tf "$work/data.tar" >"$work/data.list"
tar -tf "$work/db.tar" >"$work/db.list"
grep -q '^\.wsos/' "$work/data.list" || fail "в копии нет служебных файлов: пропускать нечего"
grep -q '^app/shop\.db$' "$work/db.list" || fail "в копии /db нет базы"
echo "ok   сервер: приложение с базой в /db, копии /data и /db сняты"

# Область программы в копии есть, а базы в ней нет.
mkdir -p "$work/bad-db/app"
echo "not a database" >"$work/bad-db/app/readme"
tar -cf "$work/bad.tar" -C "$work/bad-db" app

# Две машины разом: у каждой свой каталог и порты. База и ключи — сервера:
# сборки базы и ядра с разными ключами шли бы в один каталог.
base=$(sed -n 's/^wsos dev: base \(.*\): archiving.*/\1/p' "$log")
[[ -e $base ]] || fail "нет базы сервера"
for name in good bad; do
    mkdir "$work/$name"
    cp -r .wsos/keys "$work/$name/keys"
done
drill() { # drill ИМЯ СДВИГ АРГУМЕНТЫ... — только в фоне
    local name=$1 shift=$2
    shift 2
    # exec: сигнал уборки должен дойти до самой команды.
    exec "$repo/tools/wsos" drill "$work/data.tar" --manifest wsos.toml --app . --base "$base" --dir "$work/$name" \
        --port-offset "$shift" --check /orders "${with[@]}" "$@" >"$work/$name.log" 2>&1
}
start=$SECONDS
drill good $((off + 100)) --db "$work/db.tar" --verify "$work/verify.sh" &
good=$!
drill bad $((off + 200)) --db "$work/bad.tar" &
bad=$!
pids+=("$good" "$bad")
wait "$good" || fail "исправная копия не прошла: $(tail -20 "$work/good.log")"
grep -q "^the copy works: .*--verify ok" "$work/good.log" || fail "нет итога: $(tail -5 "$work/good.log")"
grep -q "system files of the server" "$work/good.log" || fail "не сказано о служебных файлах"
left=$(ls "$work/good/drill")
[[ $left != *.img* && $left != *ramdisk* ]] || fail "данные остались: $left"
echo "ok   исправная копия: приложение отвечает её данными, наружу хода нет, данных не осталось ($((SECONDS - start)) с)"

if wait "$bad"; then fail "копия без базы прошла"; fi
grep -q "the copy does NOT work: .*/orders answers 500" "$work/bad.log" ||
    fail "причина не названа: $(tail -20 "$work/bad.log")"
[[ ! -e $work/bad/drill/db.img ]] || fail "данные непригодной копии остались"
echo "ok   копия без базы: код 1, причина названа"

[[ $(get /orders) == "$WANT" ]] || fail "сервер изменился"
echo "ok   сервер не тронут"
echo "ok   drill${files:+ с /files}"
