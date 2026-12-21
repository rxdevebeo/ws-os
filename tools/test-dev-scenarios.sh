#!/usr/bin/env bash
# wsos dev test (этап 19, блок Г, шаг 4) в QEMU: сценарии машины против
# проекта приложения Bun вне репозитория, как в CI приложения.
#   - приложение пишет запись на том с fsync; --verify после каждого сбоя
#     проверяет, что она цела (подтверждённая запись не теряется);
#   - набор --quick (сброс, kill -9 QEMU, reboot, обрыв сети) или полный
#     (FULL=1: ещё кнопка питания, пауза ВМ, цикл аварий) проходит с кодом 0;
#   - сценарий с отказом профиля даёт код 1 (сводка сеанса — часть итога).
# Порты хоста — со сдвигом PORT_OFFSET (по умолчанию 21000).
set -euo pipefail
cd "$(dirname "$0")/.."
repo=$PWD
off=${PORT_OFFSET:-21000}
work=${XDG_CACHE_HOME:-$HOME/.cache}/wsos/test-dev-scenarios
log=$repo/out/test-dev-scenarios.log
mkdir -p out
rm -rf "$work"
mkdir -p "$work/proj"

fail() {
    echo "FAIL dev test: $*, лог: $log"
    exit 1
}

cat >"$work/proj/server.js" <<'EOF'
import { openSync, writeSync, fsyncSync, closeSync, readFileSync, existsSync } from "node:fs";
Bun.serve({
  port: 3000,
  fetch(req) {
    const path = new URL(req.url).pathname;
    if (path === "/note") {
      if (req.method === "POST") {
        const fd = openSync("/data/note", "w");
        writeSync(fd, "kept");
        fsyncSync(fd);
        closeSync(fd);
      }
      return new Response(existsSync("/data/note") ? readFileSync("/data/note", "utf8") : "none");
    }
    if (path === "/chdir") { try { process.chdir("/tmp"); return new Response("changed"); } catch (e) { return new Response(String(e.code)); } }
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
seal = true
EOF
# Проверка данных: первая — пишет запись, дальше запись должна быть цела.
cat >"$work/verify.sh" <<'EOF'
#!/bin/sh
base=${WSOS_URL%/}
got=$(curl -sf --max-time 10 "$base/note") || exit 1
if [ "$got" = none ] && [ ! -f "$0.wrote" ]; then
    [ "$(curl -sf --max-time 10 -X POST "$base/note")" = kept ] && touch "$0.wrote" && exit 0
    exit 1
fi
[ "$got" = kept ] || { echo "запись на томе: «$got»" >&2; exit 1; }
EOF
chmod +x "$work/verify.sh"

set_opt=--quick
[[ ${FULL:-0} == 1 ]] && set_opt=
cd "$work/proj"
start=$SECONDS
# shellcheck disable=SC2086
if ! "$repo/tools/wsos" dev test --manifest wsos.toml --port-offset "$off" $set_opt \
    --verify "$work/verify.sh" >"$log" 2>&1; then
    tail -30 "$log"
    fail "набор ${set_opt:-полный}: код не 0"
fi
grep -q "^ok    reset .*log: " "$log" || fail "сброс: причина не показана"
grep -q "^ok    kill .*--verify ok" "$log" || fail "kill -9: нет проверки данных"
grep -q "^ok    reboot .*no new crashes" "$log" || fail "reboot"
grep -q "^ok    link " "$log" || fail "обрыв сети"
if [[ -z $set_opt ]]; then
    grep -q "^ok    crash-loop .*recovery mode" "$log" || fail "цикл аварий"
fi
grep -q "total: profile denials 0, outbound 0" "$log" || fail "сводка сеанса не чистая"
echo "ok   dev test ${set_opt:-полный}: все сценарии машины прошли за $(((SECONDS - start) / 60)) мин, запись на томе цела"

# Отказ профиля в сеансе — код 1, даже если машина пережила сбои.
pre=$(mktemp)
cat >"$pre" <<EOF
#!/bin/sh
curl -sf --max-time 20 "\${WSOS_URL%/}/chdir" >/dev/null || true
EOF
chmod +x "$pre"
if "$repo/tools/wsos" dev test --manifest wsos.toml --port-offset "$off" --only link \
    --verify "$pre" >"$log.2" 2>&1; then
    rm -f "$pre"
    fail "отказ профиля в сеансе, а код 0: $(tail -5 "$log.2")"
fi
rm -f "$pre"
grep -q "PROFILE DENIAL: chdir" "$log.2" || fail "нет отказа chdir в итоге: $(tail -10 "$log.2")"
echo "ok   dev test: отказ профиля в сеансе — код 1"
echo "ok   dev test"
