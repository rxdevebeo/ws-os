"""Манифест образа для сборок без своего MANIFEST (kernel/src/apps.rs, крейт manifest).

  manifest.py --init "/bin/bun /app/load.js" [--tls-init /bin/wsos-tls]
              [--port 3000] [--tls-port 443] [--restart 0|1] [--profile unrestricted]
              [--gateway "gateway_limit_max = 4" ...]

Программа получает имя по файлу команды (bun, chello, ...), терминатор TLS —
имя tls. Порт входной точки — у первой программы. Профиль по умолчанию —
unrestricted: так собираются тесты слоя Linux (tools/build.sh); на сервере
(tools/hetzner.sh deploy) — профиль bun. Вывод — в stdout.
"""

import argparse
import json
import os

ap = argparse.ArgumentParser()
ap.add_argument("--init", required=True)
ap.add_argument("--tls-init")
ap.add_argument("--port", type=int, default=3000)
ap.add_argument("--tls-port", type=int, default=443)
ap.add_argument("--restart", default="1", help="не используется: программы синтезированного манифеста — с портом, перезапуск всегда")
ap.add_argument("--profile", default="unrestricted")
ap.add_argument("--gateway", action="append", default=[], help="строка gateway_* в начало манифеста")
a = ap.parse_args()


def section(name, cmd, extra):
    argv = cmd.split()
    lines = [f"[program.{name}]", f"command = {json.dumps(argv, ensure_ascii=False)}", f'profile = "{a.profile}"']
    lines += extra
    # У программы с портом и терминатора TLS перезапуск всегда (FAILURES П3,
    # П4): restart = false у них — ошибка манифеста, ключ не пишется.
    return "\n".join(lines) + "\n"


name = os.path.basename(a.init.split()[0]).lower().replace("_", "-").replace(".", "-")[:32] or "app"
out = [f"# Синтезирован tools/manifest.py (профиль {a.profile}).", f"tls_port = {a.tls_port}"]
out += [g for g in a.gateway if g.startswith("gateway_")]
out.append("")
out.append(section(name, a.init, [f"port = {a.port}"]))
if a.tls_init:
    out.append(section("tls", a.tls_init, ["tls = true", 'outbound = []']))
print("\n".join(out), end="")
