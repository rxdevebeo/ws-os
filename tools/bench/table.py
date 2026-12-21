"""Таблица стенда этапа 11а из вывода wrk (tools/hetzner-bench.sh run).

  table.py КАТАЛОГ СЦЕНАРИЙ...

В КАТАЛОГЕ: СЦЕНАРИЙ.ЦЕЛЬ.N.txt — вывод `wrk --latency` с генератора N
(цель — wsos или linux), СЦЕНАРИЙ.ЦЕЛЬ.cpu — простой процессора сервера в
середине прогона (у WS-OS — CPU 0, где сеть и ядро; у Linux — все ядра).
С нескольких генераторов: запросы в секунду и ошибки — сумма, медиана —
среднее, p99 — наибольший. Печатает таблицу Markdown.
"""
import os
import re
import sys

UNIT = {"us": 0.001, "ms": 1.0, "s": 1000.0, "m": 60000.0}


def ms(text):
    m = re.fullmatch(r"([\d.]+)(us|ms|s|m)", text.strip())
    return float(m.group(1)) * UNIT[m.group(2)] if m else None


def parse(path):
    text = open(path).read()
    rps = re.search(r"Requests/sec:\s+([\d.]+)", text)
    p50 = re.search(r"^\s+50%\s+(\S+)", text, re.M)
    p99 = re.search(r"^\s+99%\s+(\S+)", text, re.M)
    bad = re.search(r"Non-2xx or 3xx responses:\s+(\d+)", text)
    sock = re.search(r"Socket errors: connect (\d+), read (\d+), write (\d+), timeout (\d+)", text)
    return {
        "rps": float(rps.group(1)) if rps else None,
        "p50": ms(p50.group(1)) if p50 else None,
        "p99": ms(p99.group(1)) if p99 else None,
        "errors": (int(bad.group(1)) if bad else 0) + (sum(map(int, sock.groups())) if sock else 0),
    }


def collect(d, scen, target):
    runs = []
    i = 0
    while os.path.exists(f"{d}/{scen}.{target}.{i}.txt"):
        runs.append(parse(f"{d}/{scen}.{target}.{i}.txt"))
        i += 1
    if not runs or any(r["rps"] is None for r in runs):
        return None
    cpu = None
    if os.path.exists(f"{d}/{scen}.{target}.cpu"):
        t = open(f"{d}/{scen}.{target}.cpu").read().strip()
        cpu = float(t) if re.fullmatch(r"[\d.]+", t) else None
    p50s = [r["p50"] for r in runs if r["p50"] is not None]
    p99s = [r["p99"] for r in runs if r["p99"] is not None]
    return {
        "rps": sum(r["rps"] for r in runs),
        "p50": sum(p50s) / len(p50s) if p50s else None,
        "p99": max(p99s) if p99s else None,
        "errors": sum(r["errors"] for r in runs),
        "cpu": cpu,
    }


def fmt(v, digits=2):
    if v is None:
        return "—"
    return f"{v:,.0f}".replace(",", " ") if digits == 0 else f"{v:.{digits}f}"


def ab(d, scens):
    # Варианты A/B (tools/hetzner-bench.sh ab): подкаталоги d/ИМЯ.N с выводом
    # цели wsos (у вариантов linux… — linux); отношение — к первому варианту.
    def target(name):
        return "linux" if name.startswith("linux") else "wsos"

    variants = [line.split(" ", 1) for line in open(f"{d}/variants.txt").read().splitlines()]
    print("| вариант | сборка | " + " | ".join(f"{s}: запросов/с (к первому), медиана / p99, мс" for s in scens) + " |")
    print("|---|---|" + "---|" * len(scens))
    base = {s: collect(f"{d}/{variants[0][0]}", s, target(variants[0][0])) for s in scens}
    for name, build in variants:
        cells = []
        for s in scens:
            r = collect(f"{d}/{name}", s, target(name))
            if not r:
                cells.append("—")
                continue
            rel = f" ({r['rps'] / base[s]['rps']:.2f})" if base[s] and base[s]["rps"] else ""
            err = f", ошибок {fmt(r['errors'], 0)}" if r["errors"] else ""
            cells.append(f"{fmt(r['rps'], 0)}{rel}, {fmt(r['p50'])} / {fmt(r['p99'])}{err}")
        print(f"| {name} | {build} | " + " | ".join(cells) + " |")


def main():
    if sys.argv[1] == "--ab":
        return ab(sys.argv[2], sys.argv[3:])
    d, scens = sys.argv[1], sys.argv[2:]
    print("| сценарий | WS-OS, запросов/с | Linux, запросов/с | WS-OS / Linux | медиана, мс (W / L) | p99, мс (W / L) | ошибки (W / L) | простой CPU, % (W: CPU 0 / L) |")
    print("|---|---:|---:|---:|---|---|---|---|")
    for s in scens:
        w, l = collect(d, s, "wsos"), collect(d, s, "linux")
        ratio = f"{w['rps'] / l['rps']:.2f}" if w and l and l["rps"] else "—"
        g = lambda r, k, n=2: fmt(r[k], n) if r else "—"  # noqa: E731
        print(
            f"| {s} | {g(w, 'rps', 0)} | {g(l, 'rps', 0)} | {ratio} | {g(w, 'p50')} / {g(l, 'p50')} | "
            f"{g(w, 'p99')} / {g(l, 'p99')} | {g(w, 'errors', 0)} / {g(l, 'errors', 0)} | {g(w, 'cpu', 0)} / {g(l, 'cpu', 0)} |"
        )


if __name__ == "__main__":
    main()
