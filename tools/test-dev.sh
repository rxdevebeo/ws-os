#!/usr/bin/env bash
# wsos dev (этап 19, блок Г, шаг 2) в QEMU: проект приложения Bun в
# каталоге вне репозитория, как у внешнего разработчика.
#   - tools/wsos dev собирает образ с ключами разработки и запускает
#     машину; приложение отвечает на проброшенном порту хоста;
#   - .wsos не попадает в /app (ключи разработки — не в выпуск);
#   - правка файла приложения — выкатка на ходу: новый ответ без
#     перезагрузки машины;
#   - ошибка в манифесте — не выкатывается, старое работает;
#   - правка манифеста (env) — тоже на ходу, том цел;
#   - wsos deploy до подписи требует чистого сеанса: с отказами — отказ с
#     именем вызова, после исправления — проверка пройдена;
#   - wsos dev report: чистый сеанс — код 0, пики бюджетов и том; вызов,
#     снятый печатью, и соединение вне outbound — код 1 с именем вызова и
#     адресом.
# Порты хоста — со сдвигом PORT_OFFSET (по умолчанию 20000).
set -euo pipefail
cd "$(dirname "$0")/.."
repo=$PWD
off=${PORT_OFFSET:-20000}
work=${XDG_CACHE_HOME:-$HOME/.cache}/wsos/test-dev
log=$repo/out/test-dev.log
mkdir -p out
rm -rf "$work"
mkdir -p "$work/proj"
url=http://127.0.0.1:$((3000 + off))

fail() {
    echo "FAIL dev: $*, лог: $log"
    exit 1
}

cat >"$work/proj/server.js" <<'EOF'
import { readFileSync, writeFileSync, existsSync } from "node:fs";
const VERSION = "v1";
Bun.serve({
  port: 3000,
  fetch(req) {
    const path = new URL(req.url).pathname;
    if (path === "/chdir") { try { process.chdir("/tmp"); return new Response("changed"); } catch (e) { return new Response(String(e.code)); } }
    if (path === "/out") return fetch("http://203.0.113.5/").then(() => new Response("reached"), (e) => new Response("refused"));
    if (path === "/keys") return new Response(existsSync("/app/.wsos") ? "leaked" : "clean");
    if (path === "/note") {
      if (req.method === "POST") writeFileSync("/data/note", "kept");
      return new Response(existsSync("/data/note") ? readFileSync("/data/note", "utf8") : "none");
    }
    return new Response(`${VERSION} ${process.env.GREETING ?? "-"}`);
  },
});
EOF
manifest() {
    cat >"$work/proj/wsos.toml" <<EOF
volume = true

[program.app]
command = ["/bin/bun", "/app/server.js"]
profile = "bun"
port = 3000
seal = true
env = ["GREETING=$1"]
EOF
}
manifest hello

cd "$work/proj"
"$repo/tools/wsos" dev --manifest wsos.toml --port-offset "$off" >"$log" 2>&1 &
dev=$!
trap 'kill $dev 2>/dev/null || true; pkill -f "hostfwd=tcp:127.0.0.1:$((22 + off))-" 2>/dev/null || true; wait $dev 2>/dev/null || true' EXIT

wait_for() { # wait_for ТЕКСТ СЕКУНДЫ
    local deadline=$((SECONDS + $2)) got
    while ((SECONDS < deadline)); do
        kill -0 $dev 2>/dev/null || fail "wsos dev завершился: $(tail -5 "$log")"
        got=$(curl -sf --max-time 3 "$url/" 2>/dev/null || true)
        [[ $got == "$1" ]] && return 0
        sleep 1
    done
    fail "за $2 с нет ответа «$1» (последний: «${got:-}»)"
}

# Первая сборка ядра рабочей сборки и базы — минуты.
wait_for "v1 hello" 1500
for ((i = 0; i < 30; i++)); do
    grep -q "machine is up" "$log" && break
    sleep 1
done
grep -q "machine is up" "$log" || fail "нет сообщения о запуске"
[[ $(curl -sf "$url/keys") == clean ]] || fail ".wsos попал в /app"
[[ -f .wsos/keys/release_ed25519 && -f .wsos/data.img ]] || fail "нет ключей или тома в .wsos"
[[ $(curl -sf -X POST "$url/note") == kept ]] || fail "запись на том"
echo "ok   wsos dev: приложение отвечает на :$((3000 + off)), .wsos не в выпуске, ключи и том в .wsos проекта"

out=$("$repo/tools/wsos" dev report 2>&1) || fail "dev report на чистом сеансе: код $?: $out"
grep -q "peaks: memory_mib" <<<"$out" || fail "dev report без пиков: $out"
grep -q "volume: .* blocks used" <<<"$out" || fail "dev report без тома: $out"
grep -q "syscalls after start" <<<"$out" || fail "dev report без вызовов после старта: $out"
echo "ok   dev report: чистый сеанс — код 0, пики бюджетов, том, вызовы после старта"

curl -sf --max-time 20 "$url/chdir" >/dev/null || true
curl -sf --max-time 20 "$url/out" >/dev/null || true
sleep 2
if out=$("$repo/tools/wsos" dev report 2>&1); then
    fail "dev report с отказами — код 0: $out"
fi
grep -q "PROFILE DENIAL: chdir (after sealing)" <<<"$out" || fail "нет отказа chdir: $out"
grep -q "OUTBOUND DENIAL: 203.0.113.5:80" <<<"$out" || fail "нет отказа outbound: $out"
echo "ok   dev report: chdir после запечатывания и 203.0.113.5:80 вне outbound — код 1, с именем вызова и адресом"

# Сервера нет: интересно, дошла ли выкатка до связи с ним.
deploy() { WSOS_SSH_PORT=9 WSOS_RELEASE_KEY=.wsos/keys/release_ed25519 "$repo/tools/wsos" deploy 127.0.0.1 --manifest wsos.toml --app . --skip-native-check 2>&1; }
out=$(deploy) && fail "deploy без сервера — код 0"
grep -q "syscall chdir" <<<"$out" || fail "deploy после отказов: $out"
grep -q -- "--untested" <<<"$out" || fail "deploy не подсказывает --untested: $out"
echo "ok   deploy кода с отказами: отказ до подписи, с именем вызова"

qemu_starts() { grep -c "machine is rebooting" "$log" || true; }
before=$(qemu_starts)
start=$SECONDS
sed -i 's/const VERSION = "v1"/const VERSION = "v2"/' server.js
wait_for "v2 hello" 60
(($(qemu_starts) == before)) || fail "правка кода перезагрузила машину"
# Строка — после release confirm, а приложение отвечает уже до него.
for _ in $(seq 30); do grep -q "redeployed live" "$log" && break; sleep 1; done
grep -q "redeployed live" "$log" || fail "нет выкатки на ходу: $(grep 'wsos dev' "$log" | tail -5)"
echo "ok   правка кода: выкачено на ходу за $((SECONDS - start)) с, без перезагрузки"

printf 'garbage = [\n' >>wsos.toml
sleep 3
grep -q "manifest has an error, not deploying" "$log" || fail "ошибка манифеста не показана"
[[ $(curl -sf "$url/") == "v2 hello" ]] || fail "после ошибки манифеста не v2"
echo "ok   ошибка манифеста: показана с номером строки, работает прежний выпуск"

start=$SECONDS
manifest world
wait_for "v2 world" 300
(($(qemu_starts) == before)) || fail "правка env перезагрузила машину"
[[ $(curl -sf "$url/note") == kept ]] || fail "том потерян"
echo "ok   правка манифеста: выкачено на ходу за $((SECONDS - start)) с, том цел"

out=$(deploy) && fail "deploy без сервера — код 0"
! grep -q -- "--untested" <<<"$out" || fail "deploy проверенного кода: $out"
echo "ok   deploy исправленного кода: проверка сеансом пройдена"
echo "ok   dev"
