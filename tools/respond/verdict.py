#!/usr/bin/env python3
"""Пороги отзывчивости по замеру tools/hetzner-respond.sh.

    tools/respond/verdict.py result.jsonl     код 1 — порог не выдержан
    tools/respond/verdict.py --self-test

Что должно выполняться у программы рядом с нарушителями (`idle` — тот же
стенд без нарушителей):
  - отказов нет;
  - HTTP и вход с командой по SSH: p99 не больше 3 × idle + 5 мс и не больше,
    чем у Linux в том же случае;
  - fsync в /db и запись в /data: p99 не больше 3 × idle.
Случай, измеренный несколько раз, берётся последний.
"""
import json
import sys

NAMES = {"http": "HTTP", "ssh": "SSH", "tx": "/db", "put": "/data", "blob": "1 МиБ"}


def verdict(rows):
    """[(система, случай, что не выдержано)] для систем wsos*."""
    last = {(r["system"], r["case"]): r for r in rows}
    out = []
    if not any(system.startswith("wsos") for system, _ in last):
        out.append(("wsos", "все", "нет ни одного замера"))
    for (system, case), row in last.items():
        if not system.startswith("wsos"):
            continue
        for kind, name in NAMES.items():
            if row[kind]["bad"]:
                out.append((system, case, f"{name}: отказы {row[kind]['bad']}"))
        idle = last.get((system, "idle"))
        if idle is None:
            out.append((system, case, "нет замера idle"))
            continue
        linux = last.get(("linux" + system[len("wsos"):], case))
        for kind in ("http", "ssh", "tx", "put"):
            got, alone = row[kind]["p99"], idle[kind]["p99"]
            if got is None or alone is None:
                out.append((system, case, f"{NAMES[kind]}: нет данных"))
                continue
            most = 3 * alone + (5 if kind in ("http", "ssh") else 0)
            if got > most:
                out.append((system, case, f"{NAMES[kind]}: p99 {got} мс, порог {most:.1f}"))
            if kind in ("http", "ssh") and linux and linux[kind]["p99"] is not None and got > linux[kind]["p99"]:
                out.append((system, case, f"{NAMES[kind]}: p99 {got} мс, у Linux {linux[kind]['p99']}"))
    return out


def self_test():
    def row(system, case, http, ssh=40, tx=10, put=10, bad=None):
        p99 = {"http": http, "ssh": ssh, "tx": tx, "put": put, "blob": 5}
        return {"system": system, "case": case, **{k: {"p99": v, "bad": bad or {}} for k, v in p99.items()}}

    idle = [row("wsos", "idle", 2), row("linux", "idle", 4, 400)]
    failed = lambda *rows: [w for _, _, w in verdict(idle + list(rows))]
    assert failed() == []
    assert len(verdict(idle[1:])) == 1
    assert failed(row("wsos", "a", 11, 125, 30, 30)) == []
    assert len(failed(row("wsos", "a", 11.1, 125.1, 30.1, 30.1))) == 4
    assert failed(row("wsos", "a", 6), row("linux", "a", 5, 400)) == ["HTTP: p99 6 мс, у Linux 5"]
    assert len(failed(row("wsos", "a", 2, bad={"503": 1}))) == 5
    # Последний прогон заменяет прежний; другое число ядер сравнивается со своим.
    assert failed(row("wsos", "a", 99), row("wsos", "a", 2)) == []
    assert failed(row("wsos-2", "a", 2)) == ["нет замера idle"]
    print("verdict: ok")


def main():
    if sys.argv[1:] == ["--self-test"]:
        return self_test()
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    with open(sys.argv[1], encoding="utf-8") as f:
        found = verdict([json.loads(line) for line in f if line.strip()])
    for system, case, what in found:
        print(f"ПОРОГ {system} {case}: {what}")
    if found:
        sys.exit(1)
    print("пороги выдержаны")


if __name__ == "__main__":
    main()
