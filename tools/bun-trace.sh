#!/usr/bin/env bash
# Снимает системные вызовы Bun на Linux (strace) в нескольких сценариях:
# запуск, выполнение JS, чтение файла, Worker, Bun.serve. Результат — таблица вызовов.
#   BUN  путь к бинарнику Bun (по умолчанию ~/.cache/wsos/bun/bun-linux-x64/bun;
#        скачать: https://github.com/oven-sh/bun/releases, проверить SHASUMS256.txt)
#   OUT  каталог для трасс (по умолчанию out/bun-trace)
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
BUN=${BUN:-$HOME/.cache/wsos/bun/bun-linux-x64/bun}
OUT=${OUT:-out/bun-trace}
mkdir -p "$OUT"
[[ -x $BUN ]] || { echo "нет $BUN" >&2; exit 1; }
cp out/gen/BIG.BIN site/INDEX.HTM "$OUT"/
cd "$OUT"

cat >serve.js <<'JS'
let n = 0;
const server = Bun.serve({
  port: 18099,
  async fetch(req) {
    const url = new URL(req.url);
    if (++n >= 6) setTimeout(() => { server.stop(true); process.exit(0); }, 50);
    if (url.pathname === "/healthz") return new Response("ok\n");
    if (url.pathname === "/big") return new Response(Bun.file("BIG.BIN"));
    return new Response(Bun.file("INDEX.HTM"), { headers: { "content-type": "text/html" } });
  },
});
console.log("listening", server.port);
JS
cat >file.js <<'JS'
const data = await Bun.file("BIG.BIN").arrayBuffer();
const h = new Bun.CryptoHasher("sha256"); h.update(data); console.log(data.byteLength, h.digest("hex").slice(0, 16));
JS
cat >worker.js <<'JS'
const w = new Worker(new URL("./w.js", import.meta.url).href);
w.onmessage = (e) => { console.log("from worker", e.data); w.terminate(); };
w.postMessage(21);
JS
echo 'self.onmessage = (e) => postMessage(e.data * 2);' >w.js

requests() { sleep 1.5; for p in / /healthz /big / /healthz /; do curl -s -o /dev/null --max-time 5 "http://127.0.0.1:18099$p"; done; }
# trace <имя> <команда...>: полная трасса и сводка по вызовам; для serve — с запросами.
trace() {
    local name=$1; shift
    for mode in full count; do
        [[ $name == serve ]] && requests &
        if [[ $mode == full ]]; then
            timeout 60 strace -f -qq -T -o "trace-$name.txt" "$@" >"out-$name.txt" 2>&1
        else
            timeout 60 strace -f -qq -c -o "count-$name.txt" "$@" >/dev/null 2>&1
        fi
        wait
    done
    echo "$name: $(head -c 60 "out-$name.txt" | tr '\n' ' ')"
}
trace version "$BUN" --version
trace eval "$BUN" -e 'let s=0; for (let i=0;i<5e6;i++) s+=i; console.log(s)'
trace file "$BUN" file.js
trace worker "$BUN" worker.js
trace serve "$BUN" serve.js
python3 -I "$root/tools/bun-trace-analyze.py" >analysis.txt
echo "разбор: $OUT/analysis.txt"
