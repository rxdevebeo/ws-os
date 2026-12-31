#!/usr/bin/env python3
"""Замер tools/test-limits.sh: сосед и консоль, пока программа на своём пределе.

    limits-probe.py HOST_PORT КЛЮЧ_SSH ЛОГ ЯДЕР
"""
import http.client
import re
import subprocess
import sys
import threading
import time

HOST_PORT, KEY, LOG, SMP = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
SECONDS = 12
# Случай: ({программа: работа}, что должно быть в логе; None — отказа нет).
CASES = {
    "cpu": ({"cpu1": "cpu", "cpu2": "cpu"}, None),
    "memory": ({"small": "memory"}, r"small\[\d+\]: memory_mib is used up"),
    "threads": ({"small": "threads"}, r"small\[\d+\]: threads is used up"),
    "fds": ({"small": "fds"}, r"small\[\d+\]: fds is used up"),
    "heap": ({"heap": "heap"}, r"heap\[\d+\]: kernel_heap_kib is used up"),
    "data": ({"space": "data"}, r"space\[\d+\]: data_mib is used up"),
    "names": ({"space": "names"}, r"space\[\d+\]: data_files is used up"),
    "tmp": ({"space": "tmp"}, r"space\[\d+\]: tmp_mib is used up"),
    "db": ({"space": "db"}, r"space\[\d+\]: db_mib is used up"),
    "kernel": ({"disk": "wdb"}, None),
}
# Сверх трёх одиночных, мс: остановки эмуляции.
SLACK = {"http": 50, "tx": 100, "ssh": 500}


def get(program, path="/", c=None, timeout=60):
    own = c is None
    c = c or http.client.HTTPConnection("127.0.0.1", HOST_PORT + 2, timeout=timeout)
    try:
        c.request("GET", path, headers={"Host": f"own-{program}.test"})
        r = c.getresponse()
        body = r.read()
        if r.status != 200:
            raise RuntimeError(f"{program}{path}: {r.status}")
        return body
    finally:
        if own:
            c.close()


def patient(program, path, tries=60):
    """Запрос нарушителю: на пределе он может не принять соединение или упасть."""
    for left in range(tries, -1, -1):
        try:
            return get(program, path, timeout=10).decode()
        except (OSError, RuntimeError, http.client.HTTPException) as e:
            if not left:
                sys.exit(f"{program}{path}: {e}")
            time.sleep(1)


def console(*command):
    return subprocess.run(
        ["ssh", "-F", "/dev/null", "-p", str(HOST_PORT + 1), "-i", KEY, "-o", "BatchMode=yes",
         "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
         "-o", "LogLevel=ERROR", "wsos@127.0.0.1", *command],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)


def watch(kind, gap, until, out):
    times, bad, c = [], [], None
    while time.monotonic() < until:
        start = time.monotonic()
        try:
            if kind == "ssh":
                r = console("ps")
                if r.returncode or not r.stdout:
                    raise RuntimeError(r.stderr.strip() or f"код {r.returncode}")
            else:
                c = c or http.client.HTTPConnection("127.0.0.1", HOST_PORT + 2, timeout=30)
                get("site" if kind == "http" else "base", "/" if kind == "http" else "/tx", c)
            times.append((time.monotonic() - start) * 1000)
        except Exception as e:  # noqa: BLE001 — любой сбой — отказ соседу
            bad.append(f"{type(e).__name__} {e}"[:80])
            if c:
                c.close()
            c = None
        time.sleep(gap)
    times.sort()
    # Меньше ста замеров — самый долгий.
    out[kind] = (times[min(len(times) - 1, int(len(times) * 0.99))] if times else float("inf"), bad, len(times))


def measure():
    out, until = {}, time.monotonic() + SECONDS
    jobs = [threading.Thread(target=watch, args=(k, gap, until, out))
            for k, gap in (("http", 0.02), ("tx", 0.05), ("ssh", 0.5))]
    for j in jobs:
        j.start()
    for j in jobs:
        j.join()
    return out


def traffic(until):
    while time.monotonic() < until:
        try:
            get("disk", "/blob")
        except Exception:  # noqa: BLE001 — нарушителю и отказать можно
            time.sleep(0.1)


def said(pattern):
    """Есть ли строка: порт пропускает строки под нагрузкой, в журнале ядра они есть."""
    for _ in range(10):
        with open(LOG, encoding="utf-8", errors="replace") as f:
            if re.search(pattern, f.read()):
                return True
        if re.search(pattern, console("log", "5000").stdout):
            return True
        time.sleep(1)
    return False


def throttled(program):
    m = re.search(rf"^cpu {program}:.*?throttled (\d+) ms", console("ps").stdout, re.M)
    return int(m[1]) if m else 0


def run(case):
    hogs, cause = CASES[case]
    waited = {h: throttled(h) for h in hogs} if case == "cpu" else {}
    for h, what in hogs.items():
        patient(h, "/count")
        for _ in range(60):
            if patient(h, f"/do?what={what}&s={SECONDS + 4}").startswith("ok"):
                break
            time.sleep(1)
    if case == "kernel":
        for _ in range(4):
            threading.Thread(target=traffic, args=(time.monotonic() + SECONDS + 2,)).start()
    time.sleep(2)
    got = measure()
    time.sleep(3)
    wrong = []
    counts = {h: patient(h, "/count").split() for h in hogs}
    for h in waited:
        if throttled(h) <= waited[h]:
            wrong.append(f"{h} не ждала своей доли процессора")
    if cause:
        # Перезапуск после отказа обнуляет счёт: тогда о пределе говорит лог.
        if int(next(iter(counts.values()))[0]) < 2 and case != "memory":
            wrong.append(f"нарушителю отказали меньше двух раз: {counts}")
        if not said(cause):
            wrong.append(f"в логе нет причины: {cause}")
    return got, counts, wrong


def text(got):
    return ", ".join(f"{k} {got[k][0]:.0f} мс ({got[k][2]})" for k in ("http", "tx", "ssh"))


for p in ("site", "base", "disk", "cpu1", "cpu2", "small", "heap", "space"):
    patient(p, "/", 240)
measure()  # прогрев
alone = measure()
print(f"     SMP={SMP}: одни — {text(alone)}", flush=True)
failed = []
for case in CASES:
    for _ in range(3):
        got, counts, wrong = run(case)
        for kind, (worst, bad, _) in got.items():
            if bad:
                wrong.append(f"{kind}: отказы {bad[:3]}")
            most = 3 * alone[kind][0] + SLACK[kind]
            if worst > most:
                wrong.append(f"{kind}: {worst:.0f} мс, порог {most:.0f}")
        print(f"     {case}: {text(got)}; {counts} {'; '.join(wrong)}", flush=True)
        if not wrong:
            break
    if wrong:
        failed.append(f"{case}: {'; '.join(wrong)}")
    else:
        print(f"ok   {case}: сосед и консоль в пределах", flush=True)
check = get("base", "/check").decode().strip()
if check != "ok 0":
    failed.append(f"база: {check}")
with open(LOG, encoding="utf-8", errors="replace") as f:
    if re.search(r"(site|base)\[\d+\]: exited", f.read()):
        failed.append("сосед перезапускался")
sys.exit("\n".join(failed) or 0)
