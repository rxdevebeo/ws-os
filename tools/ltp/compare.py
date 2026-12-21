#!/usr/bin/env python3
"""Итоги одних и тех же тестов LTP на Linux и в WS-OS (tools/test-ltp.sh).

compare.py LINUX.log WS-OS.log EXPECTED — печатает тесты, которые на Linux
прошли, а в WS-OS нет. EXPECTED — известные расхождения: «имя  причина» в строке;
«~имя» — может и пройти (зависит от скорости машины).
Код 1: есть расхождение вне списка или лишняя строка в нём.
"""
import collections
import re
import sys


def read(path):
    tests, name = collections.OrderedDict(), None
    for line in open(path, encoding="utf-8", errors="replace"):
        line = re.sub(r"\x1b\[[0-9;]*m", "", line.rstrip("\r\n"))
        if m := re.search(r"LTP-BEGIN (\S+)", line):
            name = m[1]
            tests[name] = []
        elif name and (m := re.search(r"\b(TPASS|TFAIL|TBROK|TCONF|TWARN): ?(.*)", line)):
            tests[name].append((m[1], m[2]))
        elif name and (m := re.search(r"Test timeouted|terminated by signal|killed by signal.*|exception.*", line)):
            tests[name].append(("TBROK", m[0]))
    return tests


def verdict(lines):
    kinds = {k for k, _ in lines}
    for k in ("TFAIL", "TBROK"):
        if k in kinds:
            return k
    if "TPASS" in kinds:
        return "TCONF" if "TCONF" in kinds else "TPASS"
    return "TCONF" if "TCONF" in kinds else "NONE"


def main():
    linux, wsos = read(sys.argv[1]), read(sys.argv[2])
    known, maybe = {}, set()
    for line in open(sys.argv[3], encoding="utf-8"):
        if line.strip() and not line.startswith("#"):
            name, _, why = line.strip().partition(" ")
            if name.startswith("~"):
                name = name[1:]
                maybe.add(name)
            known[name] = why.strip()
    count, bad, seen = collections.Counter(), [], set()
    for name, lines in linux.items():
        if verdict(lines) not in ("TPASS", "TCONF"):
            count["не проходит на Linux"] += 1
            seen.add(name)
            continue
        got = wsos.get(name)
        ours = verdict(got) if got is not None else "НЕ ЗАПУСКАЛСЯ"
        if ours == verdict(lines) or ours == "TPASS":
            count["совпало"] += 1
            continue
        seen.add(name)
        if name in known:
            count["известное расхождение"] += 1
            continue
        count["новое расхождение"] += 1
        bad.append(name)
        print(f"{name}: Linux {verdict(lines)}, WS-OS {ours}")
        for kind, text in [x for x in got or [] if x[0] != "TPASS"][:4]:
            print(f"    {kind}: {text[:170]}")
    stale = sorted(set(known) - seen - maybe)
    for name in stale:
        print(f"{name}: в списке известных, но расхождения нет")
    print(", ".join(f"{k} {v}" for k, v in count.items()))
    return 1 if bad or stale else 0


sys.exit(main())
