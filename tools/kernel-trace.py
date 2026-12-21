#!/usr/bin/env python3
"""Адреса ядра в логе или отчёте о сбое — именами функций.

    ssh HOST crash | python3 tools/kernel-trace.py - ELF
    python3 tools/kernel-trace.py ЛОГ [ELF ядра]

Ядро загружается по случайному адресу (KASLR), поэтому адрес из сообщения
сам по себе ничего не значит. База есть в том же логе: строка `kernel base`
при загрузке и перед перезагрузкой после сбоя. Скрипт печатает строки, где
есть адреса образа ядра, и под каждой — функцию и место в исходном коде.
ELF — той же сборки: `out/…`, $WSOS_TARGET_DIR или раздел `kernel` выпуска
до `strip`.
"""
import os
import re
import subprocess
import sys

TARGET = os.environ.get("WSOS_TARGET_DIR", os.path.expanduser("~/.cache/wsos/target"))
BASE = re.compile(r"kernel base (0x[0-9a-f]{16})\b")
ADDRESS = re.compile(r"\b(?:0x)?(ffff[0-9a-f]{12})\b")


def image_size(elf):
    out = subprocess.run(["readelf", "-lW", elf], capture_output=True, text=True, check=True).stdout
    return max(int(p[2], 16) + int(p[5], 16) for p in map(str.split, out.splitlines()) if p and p[0] == "LOAD")


def main():
    if len(sys.argv) not in (2, 3):
        sys.exit(__doc__)
    elf = sys.argv[2] if len(sys.argv) > 2 else os.path.join(TARGET, "x86_64-unknown-none/release/wsos-kernel")
    source = sys.stdin if sys.argv[1] == "-" else open(sys.argv[1], encoding="utf-8", errors="replace")
    size = image_size(elf)
    # База после сбоя пишется ниже адресов: подходит ближайшая из всех.
    lines = source.read().splitlines()
    bases = sorted({int(m[1], 16) for line in lines for m in BASE.finditer(line)})
    if not bases:
        sys.exit("нет строки «kernel base»: адреса этого лога не разобрать")
    found = 0
    for line in lines:
        if BASE.search(line):
            continue
        offsets = [a - b for a in (int(m[1], 16) for m in ADDRESS.finditer(line)) for b in bases if 0 <= a - b < size]
        if not offsets:
            continue
        print(line)
        for offset in offsets:
            names = subprocess.run(
                ["addr2line", "-f", "-C", "-i", "-e", elf, hex(offset)], capture_output=True, text=True, check=True
            ).stdout.splitlines()
            for name, where in zip(names[::2], names[1::2]):
                print(f"    +{offset:#x} {name} {where}")
            found += 1
    if not found:
        sys.exit("адресов образа ядра в логе нет")


if __name__ == "__main__":
    main()
