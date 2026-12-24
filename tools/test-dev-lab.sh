#!/usr/bin/env bash
# wsos dev --net lab (этап 19, блок Г, шаг 5) в QEMU: сеть стенда
# tools/netlab.py serve вместо user-сети QEMU.
#   - гость получает адрес как у Hetzner (DHCP: /32, шлюз вне подсети);
#   - соединения с хоста приходят приложению с разных адресов
#     198.51.100.10–13 (X-Forwarded-For входной точки);
#   - 2 МиБ в гостя и 2 МиБ обратно — без потерь (окно, сегменты, повторы
#     ретранслятора);
#   - консоль SSH работает через стенд (wsos dev report).
# Порты хоста — со сдвигом PORT_OFFSET (по умолчанию 22000).
set -euo pipefail
cd "$(dirname "$0")/.."
source tools/log.sh
repo=$PWD
off=${PORT_OFFSET:-22000}
work=${XDG_CACHE_HOME:-$HOME/.cache}/wsos/test-dev-lab
log=$repo/out/test-dev-lab.log
mkdir -p out
rm -rf "$work"
mkdir -p "$work/proj"
url=http://127.0.0.1:$((3000 + off))

fail() {
    echo "FAIL dev lab: $*, лог: $log"
    exit 1
}

cat >"$work/proj/server.js" <<'EOF'
const big = new Uint8Array(2 << 20).map((_, i) => (i * 7) & 255);
Bun.serve({
  port: 3000,
  maxRequestBodySize: 8 << 20,
  async fetch(req) {
    const path = new URL(req.url).pathname;
    if (path === "/ip") return new Response(req.headers.get("x-forwarded-for") ?? "-");
    if (path === "/big") return new Response(big);
    if (path === "/echo") {
      const body = new Uint8Array(await req.arrayBuffer());
      return new Response(new Bun.CryptoHasher("sha256").update(body).digest("hex"));
    }
    return new Response("ok");
  },
});
EOF
cat >"$work/proj/wsos.toml" <<'EOF'
volume = true

[program.app]
command = ["/bin/bun", "/app/server.js"]
profile = "bun"
port = 3000
EOF

cd "$work/proj"
"$repo/tools/wsos" dev --manifest wsos.toml --port-offset "$off" --net lab --no-watch >"$log" 2>&1 &
dev=$!
trap 'kill $dev 2>/dev/null || true; pkill -f "netlab.py serve hetzner" -P $dev 2>/dev/null || true; wait $dev 2>/dev/null || true' EXIT

deadline=$((SECONDS + 1500))
until [[ $(curl -sf --max-time 5 "$url/" 2>/dev/null) == ok ]]; do
    kill -0 $dev 2>/dev/null || fail "wsos dev завершился: $(tail -5 "$log")"
    ((SECONDS < deadline)) || fail "приложение не ответило"
    sleep 2
done
log_has "203.0.113.10" || fail "гость не получил адрес стенда 203.0.113.10"
echo "ok   --net lab: гость на 203.0.113.10/32 (DHCP стенда), приложение отвечает через ретранслятор"

seen=$(for _ in 1 2 3 4 5 6 7 8; do curl -sf --max-time 10 "$url/ip"; echo; done | sort -u)
n=$(grep -c '^198\.51\.100\.1[0-3]$' <<<"$seen" || true)
((n >= 2)) || fail "адреса клиентов не разные: $seen"
echo "ok   адреса клиентов: $(tr '\n' ' ' <<<"$seen")"

want=$(python3 -I -c 'import hashlib; print(hashlib.sha256(bytes((i*7)&255 for i in range(2<<20))).hexdigest())')
got=$(curl -sf --max-time 120 "$url/big" | sha256sum | cut -d' ' -f1)
[[ $got == "$want" ]] || fail "2 МиБ из гостя испорчены"
head -c $((2 << 20)) /dev/urandom >"$work/up.bin"
want=$(sha256sum "$work/up.bin" | cut -d' ' -f1)
got=$(curl -sf --max-time 120 --data-binary "@$work/up.bin" "$url/echo")
[[ $got == "$want" ]] || fail "2 МиБ в гостя испорчены ($got)"
echo "ok   2 МиБ из гостя и в гостя — целы"

out=$("$repo/tools/wsos" dev report 2>&1) || fail "dev report через стенд: $out"
grep -q "volume: .* blocks used" <<<"$out" || fail "консоль через стенд не ответила: $out"
echo "ok   консоль SSH через стенд: dev report с живыми данными"
echo "ok   dev lab"
