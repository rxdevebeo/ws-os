#!/usr/bin/env python3
"""Профиль CPU 0 сервера WS-OS в именах функций (этап 11а).

    ssh HOST profile 10 > out/profile.txt
    python3 tools/profile.py out/profile.txt [ELF ядра] [PID=ELF программы ...]

`profile 5 all` — со всех ядер: доли по ядрам и где идут программы (их
собственные функции — по `PID=ELF`).

Вход — вывод `ssh HOST profile`: строка `anchor` (адрес `profile::sample_kernel`
в загруженном ядре), итоги и цепочки `число адрес адрес ...` (первый адрес —
прерванная инструкция, дальше — адреса возврата). Смещение загрузки — разница
между `anchor` и адресом той же функции в ELF. Имена — `addr2line -f -C -i`
(у release-сборки есть отладочные сведения).

Выводит долю простоя (`hlt` исполнителя), программ и ядра, затем функции по
собственному времени (верх цепочки) и по включённому (функция где-то в
цепочке), и самые частые цепочки целиком.
"""
import collections
import os
import subprocess
import sys

TARGET = os.environ.get("WSOS_TARGET_DIR", os.path.expanduser("~/.cache/wsos/target"))


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    programs = dict(a.split("=", 1) for a in sys.argv[2:] if "=" in a)
    rest = [a for a in sys.argv[2:] if "=" not in a]
    elf = rest[0] if rest else os.path.join(TARGET, "x86_64-unknown-none/release/wsos-kernel")
    anchor = None
    head = ""
    stacks = []
    cpus = []
    places = collections.defaultdict(list)
    for line in open(sys.argv[1]):
        parts = line.split()
        if not parts:
            continue
        if parts[0] == "anchor":
            anchor = int(parts[1], 16)
        elif parts[0] == "seconds":
            head = line.strip()
        elif parts[0] == "cpu":
            cpus.append(line.strip())
        elif parts[0] == "user":
            places[parts[1]].append((int(parts[2]), int(parts[3], 16)))
        elif parts[0].isdigit():
            stacks.append((int(parts[0]), [int(a, 16) for a in parts[1:]]))
    if anchor is None:
        sys.exit("нет строки anchor: это не вывод ssh HOST profile")
    nm = subprocess.run(["nm", "-C", elf], capture_output=True, text=True, check=True).stdout
    link = next((int(l.split()[0], 16) for l in nm.splitlines() if l.endswith(" wsos_kernel::profile::sample_kernel")), None)
    if link is None:
        sys.exit(f"в {elf} нет wsos_kernel::profile::sample_kernel")
    slide = anchor - link

    addrs = sorted({a for _, chain in stacks for a in chain})
    # Адрес возврата указывает за call: имя ищем по адресу на байт раньше.
    query = [a - slide - (0 if i == 0 else 1) for _, chain in stacks for i, a in enumerate(chain)]
    # Вне образа ядра (адрес программы в кольце 0 на входе в ядро и т. п.) — «?».
    uniq = sorted({a for a in query if 0 <= a < 1 << 32})
    out = subprocess.run(["addr2line", "-f", "-C", "-e", elf] + [hex(a) for a in uniq], capture_output=True, text=True, check=True).stdout.splitlines()
    names = collections.defaultdict(lambda: "?")
    names.update({a: short(out[2 * i]) for i, a in enumerate(uniq)})
    del addrs

    user = int(head.split(" user ")[1].split()[0]) if " user " in head else 0
    # Простой (hlt) ядро отмечает само; старые выводы — по имени функции.
    marked_idle = int(head.split(" idle ")[1].split()[0]) if " idle " in head else 0
    total = sum(c for c, _ in stacks) + user + marked_idle
    if total == 0:
        sys.exit("выборок нет")
    self_t = collections.Counter()
    incl = collections.Counter()
    chains = collections.Counter()
    idle = marked_idle
    for count, chain in stacks:
        if chain == [0]:
            # Редкие цепочки, не вошедшие в вывод ядра.
            self_t["(редкие цепочки)"] += count
            continue
        fns = [names[a - slide - (0 if i == 0 else 1)] for i, a in enumerate(chain)]
        if any("enable_and_hlt" in f or f.endswith("::hlt") for f in fns[:2]):
            idle += count
            continue
        self_t[fns[0]] += count
        for f in set(fns):
            incl[f] += count
        chains[" < ".join(fns[:5])] += count
    kernel = total - idle - user
    print(head)
    print(f"выборок {total}: простой {pct(idle, total)}, программы {pct(user, total)}, ядро {pct(kernel, total)}")
    for line in cpus:
        print(line)
    for pid, at in places.items():
        print(f"\nпрограмма {pid}: {pct(sum(c for c, _ in at), total)}")
        if pid in programs:
            print_user(programs[pid], at, total)
    print("\nсобственное время (доля всех выборок):")
    for f, c in self_t.most_common(30):
        print(f"  {pct(c, total):>6}  {f}")
    print("\nвключённое время:")
    for f, c in incl.most_common(40):
        print(f"  {pct(c, total):>6}  {f}")
    print("\nцепочки:")
    for f, c in chains.most_common(25):
        print(f"  {pct(c, total):>6}  {f}")


def print_user(elf, places, total):
    addrs = [hex(a) for _, a in places]
    out = subprocess.run(["addr2line", "-f", "-C", "-e", elf] + addrs, capture_output=True, text=True, check=True).stdout.splitlines()
    self_t = collections.Counter()
    for i, (count, _) in enumerate(places):
        self_t[short(out[2 * i])] += count
    for f, c in self_t.most_common(40):
        print(f"  {pct(c, total):>6}  {f}")


def short(name):
    # Без параметров обобщений и хеша: wsos_kernel::net::tcp::maintain.
    depth = 0
    s = []
    for ch in name:
        if ch == "<":
            depth += 1
        elif ch == ">":
            depth -= 1
        elif depth == 0:
            s.append(ch)
    return "".join(s).replace("wsos_kernel::", "")


def pct(c, total):
    return f"{100 * c / total:.1f}%"


if __name__ == "__main__":
    main()
