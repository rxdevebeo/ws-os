#!/usr/bin/env python3
"""Забытые ресурсы сценариев Hetzner Cloud: показать и удалить.

  hetzner-sweep.py                        все ресурсы проекта: чьи и сколько живут
  hetzner-sweep.py delete [--hours N]     удалить стенды сценариев старше N часов (6)
                          [--stand ИМЯ]   только этот стенд

Работает из Windows, WSL и Linux: нужен только Python. Токен — HETZNER_API_TOKEN
в окружении или в .env в корне репозитория.

Стенд — все ресурсы с одной меткой wsos=ИМЯ. Он удаляется целиком и только если
старше срока самый новый из его ресурсов: сценарий, который ещё пересоздаёт
серверы, не считается забытым. Не удаляются:
  - ресурсы без метки сценария или с именем не на wsos-;
  - ресурсы с защитой от удаления (Hetzner Console, Protection);
  - сеть, в которой есть чужой сервер.

Сценарии tools/hetzner-*.sh и tools/cloud-smoke.sh вызывают delete, когда
создают стенд. Стенд нужен дольше шести часов — HETZNER_SWEEP_HOURS=48 у всех, кто
запускает сценарии, или защита от удаления у его ресурсов.

Код возврата: 1 — ошибка API или что-то не удалилось.
"""

import argparse
import datetime
import json
import math
import os
from pathlib import Path
import re
import sys
import time
import urllib.error
import urllib.request

API = "https://api.hetzner.cloud/v1"
# Метки wsos=ИМЯ всех сценариев; сверяет tools/test-hetzner-sweep.py.
STANDS = frozenset("apps backends bench files fsync gates gatesgen kernel loadgen private quota recovery respond respondgen room smoke swap volume".split())
# В порядке удаления: диск, адрес и сеть освобождаются после серверов.
KINDS = {"servers": "сервер", "volumes": "диск", "primary_ips": "адрес", "networks": "сеть"}
HOURS = 6
ATTEMPTS, PAUSE = 24, 5


class Failure(Exception):
    pass


def token():
    value = os.environ.get("HETZNER_API_TOKEN", "")
    env = Path(__file__).resolve().parent.parent / ".env"
    if not value and env.is_file():
        # .env не исполняется: из него берётся только это значение.
        found = re.findall(r"""^\s*(?:export\s+)?HETZNER_API_TOKEN=["']?([A-Za-z0-9]*)["']?\s*$""",
                           env.read_text(encoding="utf-8", errors="replace"), re.M)
        value = found[-1] if found else ""
    if not value:
        raise Failure("нет HETZNER_API_TOKEN (окружение или .env)")
    return value


def call(method, path):
    """Список при отказе самого API (5xx, нет связи) запрашивается снова;
    удаление повторяет remove()."""
    for attempt in range(ATTEMPTS):
        try:
            return call_once(method, path)
        except Failure as error:
            code = getattr(error, "code", None)
            if method != "GET" or attempt + 1 == ATTEMPTS or not (code is None or code == 429 or code >= 500):
                raise
            time.sleep(PAUSE)


def call_once(method, path):
    request = urllib.request.Request(API + path, method=method, headers={"Authorization": f"Bearer {token()}"})
    try:
        with urllib.request.urlopen(request, timeout=30) as reply:
            body = reply.read()
    except urllib.error.HTTPError as error:
        try:
            reason = json.loads(error.read())["error"]["message"]
        except (ValueError, KeyError, TypeError):
            reason = error.reason
        failure = Failure(f"{method} {path}: {error.code} {reason}")
        failure.code = error.code
        raise failure from None
    except OSError as error:
        raise Failure(f"{method} {path}: {error}") from None
    return json.loads(body) if body else {}


def resources():
    found = []
    for kind in KINDS:
        page = 1
        while page:
            reply = call("GET", f"/{kind}?per_page=50&page={page}")
            for item in reply[kind]:
                item["kind"] = kind
                found.append(item)
            page = reply["meta"]["pagination"]["next_page"]
    return found


def stand_of(item):
    """Имя стенда или None, если ресурс создал не сценарий."""
    name = item["labels"].get("wsos")
    return name if name in STANDS and item["name"].startswith("wsos-") else None


def age(item, now):
    return (now - datetime.datetime.fromisoformat(item["created"].replace("Z", "+00:00"))).total_seconds() / 3600


def title(item):
    return f"{KINDS[item['kind']]} {item['name']} ({item['id']})"


def stale(items, hours, now, only=None):
    """Стенды, у которых и самый новый ресурс старше срока."""
    stands = {}
    for item in items:
        name = stand_of(item)
        if name and only in (None, name):
            stands.setdefault(name, []).append(item)
    return {name: group for name, group in sorted(stands.items()) if min(age(i, now) for i in group) >= hours}


def kept(item, group):
    """Почему ресурс забытого стенда удалять нельзя; пусто — можно."""
    if item.get("protection", {}).get("delete"):
        return "защита от удаления"
    if item["kind"] == "networks":
        own = {i["id"] for i in group if i["kind"] == "servers"}
        if set(item.get("servers", [])) - own:
            return "в сети есть чужой сервер"
    return ""


def show(items, now):
    if not items:
        print("в проекте Hetzner ничего нет")
    for item in sorted(items, key=lambda i: (stand_of(i) or "~", list(KINDS).index(i["kind"]), i["name"])):
        whose = f"стенд {stand_of(item)}" if stand_of(item) else "не сценарий"
        print(f"{age(item, now):7.1f} ч  {whose:15}  {title(item)}")


def remove(group):
    """Удалить стенд; вернуть то, что осталось, с причиной."""
    left = []
    for kind in KINDS:
        queue = []
        for item in (i for i in group if i["kind"] == kind):
            reason = kept(item, group)
            left.append((item, reason)) if reason else queue.append(item)
        # Диск и адрес заняты, пока сервер удаляется, — повторять.
        for attempt in range(ATTEMPTS):
            waiting = []
            for item in queue:
                try:
                    call("DELETE", f"/{kind}/{item['id']}")
                except Failure as error:
                    if getattr(error, "code", None) != 404:  # 404 — уже удалили
                        waiting.append((item, str(error)))
                        continue
                print(f"удалён: {title(item)}", flush=True)
            queue = [item for item, _ in waiting]
            if not queue:
                break
            if attempt + 1 < ATTEMPTS:
                time.sleep(PAUSE)
        else:
            left += waiting
    return left


def sweep(hours, only):
    left = []
    for name, group in stale(resources(), hours, datetime.datetime.now(datetime.timezone.utc), only).items():
        print(f"стенд {name} забыт больше {hours:g} ч назад — удаляю", flush=True)
        left += remove(group)
    for item, reason in left:
        print(f"ВНИМАНИЕ: остался {title(item)}: {reason}", file=sys.stderr)
    return 1 if left else 0


def positive(text):
    value = float(text)
    if not (math.isfinite(value) and value > 0):
        raise argparse.ArgumentTypeError("нужно число часов больше нуля")
    return value


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):  # консоль Windows — не UTF-8
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", nargs="?", choices=["list", "delete"], default="list")
    parser.add_argument("--hours", type=positive, default=HOURS)
    parser.add_argument("--stand", choices=sorted(STANDS))
    args = parser.parse_args(argv)
    try:
        if args.command == "delete":
            return sweep(args.hours, args.stand)
        show(resources(), datetime.datetime.now(datetime.timezone.utc))
        return 0
    except Failure as error:
        print(f"hetzner-sweep: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
