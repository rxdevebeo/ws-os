#!/usr/bin/env python3
"""Несколько серверов WS-OS сразу: сводка, сверка с желаемым
состоянием и его применение по SSH, параллельно. Только стандартная
библиотека и ssh.

  tools/fleet.py HOSTS status            здоровье, выпуск и отличия от файла состояния
  tools/fleet.py HOSTS diff              что изменит apply на каждом сервере
  tools/fleet.py HOSTS apply             применить: сначала diff по всем, и только если
                                         каждый сервер принял файл — по одному
  tools/fleet.py HOSTS run -- КОМАНДА…   команда консоли на каждом

HOSTS — файл, строка на сервер (# — комментарий):

  АДРЕС[:ПОРТ] [ФАЙЛ_СОСТОЯНИЯ]          путь — от каталога файла HOSTS

Ключ — с правами status и config (key add can=status,config expires=90d …).
WSOS_SSH_KEY — файл ключа, WSOS_KNOWN_HOSTS — ключи хостов (иначе как у ssh);
неизвестный ключ хоста — отказ. Код выхода: 0 — все серверы ответили, а у
status и diff отличий нет; 1 — есть отличия; 2 — ошибка.
"""
import concurrent.futures
import json
import os
import pathlib
import re
import subprocess
import sys

TIMEOUT = 180


def hosts(path):
    out = []
    for n, line in enumerate(path.read_text("utf-8").splitlines(), 1):
        words = line.split("#")[0].split()
        if not words:
            continue
        # Адрес идёт в ssh: ведущий «-» стал бы его ключом.
        m = re.fullmatch(r"(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9][A-Za-z0-9.-]*)(?::(\d{1,5}))?", words[0])
        if not m or len(words) > 2:
            sys.exit(f"{path}:{n}: АДРЕС[:ПОРТ] [ФАЙЛ_СОСТОЯНИЯ]")
        state = path.parent / words[1] if len(words) == 2 else None
        if state and not state.is_file():
            sys.exit(f"{path}:{n}: нет файла {state}")
        out.append((words[0], m[1].strip("[]"), m[2] or "22", state))
    if not out:
        sys.exit(f"{path}: серверов нет")
    return out


def console(host, command, data=b""):
    """Команда консоли: код выхода, вывод, ошибка."""
    _, address, port, _ = host
    args = ["ssh", "-p", port, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=yes"]
    if key := os.environ.get("WSOS_SSH_KEY"):
        args += ["-i", key, "-o", "IdentitiesOnly=yes"]
    if known := os.environ.get("WSOS_KNOWN_HOSTS"):
        args += ["-o", f"UserKnownHostsFile={known}"]
    args += ["--", f"wsos@{address}", command]
    try:
        r = subprocess.run(args, input=data, capture_output=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        return 255, "", f"нет ответа за {TIMEOUT} с"
    return r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace").strip()


def answer(host, command, data=b""):
    """Ответ JSON или текст ошибки."""
    code, out, err = console(host, command, data)
    try:
        value = json.loads(out)
    except ValueError:
        return None, err or out.strip() or f"код {code}"
    if code != 0:
        return None, value.get("error", {}).get("text", f"код {code}")
    return value, None


def printable(text):
    """Ответ сервера — данные: управляющие знаки в терминал не идут."""
    return "".join(c if c.isprintable() or c in "\n\t" else "?" for c in text)


def status(host):
    s, why = answer(host, "status --json")
    if why:
        return 2, f"ошибка: {why}"
    slots = s["release"]["slots"]
    code = next((x["id"] for x in slots if x["slot"] == s["release"]["running"] and x["id"]), "образа")
    text = f"{s['health']}, выпуск {code}"
    if s["release"]["trial"]:
        text += " (проба)"
    if host[3]:
        d, why = answer(host, "state diff --json", host[3].read_bytes())
        if why:
            return 2, f"{text}, состояние: ошибка: {why}"
        n = len(d["add"]) + len(d["del"])
        drift = len(d["missing"]) + len(d["extra"])
        text += ", состояние как в файле" if not n + drift else f", отличий {n}, ключей и секретов {drift}"
        return int(n + drift > 0), text
    return 0, text


def diff(host):
    if not host[3]:
        return 0, "файла состояния нет"
    d, why = answer(host, "state diff --json", host[3].read_bytes())
    if why:
        return 2, f"ошибка: {why}"
    lines = [f"- {x}" for x in d["del"]] + [f"+ {x}" for x in d["add"]]
    lines += [f"! {x} (нет на сервере)" for x in d["missing"]] + [f"! {x} (нет в файле)" for x in d["extra"]]
    return int(bool(lines)), "\n  ".join(lines) or "отличий нет"


def apply(host):
    if not host[3]:
        return 0, "файла состояния нет"
    code, out, err = console(host, "state apply", host[3].read_bytes())
    return (2 if code else 0), "\n  ".join((out.strip() + "\n" + err).strip().splitlines())


def every(servers, f):
    """`f` на всех сразу; вывод — в порядке файла. Худший код."""
    worst = 0
    with concurrent.futures.ThreadPoolExecutor(16) as pool:
        for host, (code, text) in zip(servers, pool.map(f, servers)):
            print(f"{host[0]}: {printable(text)}", flush=True)
            worst = max(worst, code)
    return worst


def main():
    args = sys.argv[1:]
    if len(args) < 2 or args[1] not in ("status", "diff", "apply", "run") or (args[1] == "run") != (len(args) > 2):
        sys.exit(__doc__)
    servers = hosts(pathlib.Path(args[0]))
    if args[1] == "run":
        command = " ".join(args[3:] if args[2] == "--" else args[2:])

        def run(host):
            code, out, err = console(host, command)
            return (2 if code else 0), "\n  ".join((out.strip() + "\n" + err).strip().splitlines())

        return every(servers, run)
    if args[1] != "apply":
        return every(servers, {"status": status, "diff": diff}[args[1]])
    if every(servers, diff) == 2:
        print("не применено нигде: файл принят не всеми", file=sys.stderr)
        return 2
    # По одному: ошибка на первом сервере не доходит до остальных.
    for host in servers:
        code, text = apply(host)
        print(f"{host[0]}: {printable(text)}", flush=True)
        if code:
            print(f"остановлено на {host[0]}", file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
