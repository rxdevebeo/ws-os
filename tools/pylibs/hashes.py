#!/usr/bin/env python3
"""Добавляет к списку «имя==версия» суммы sha256 с PyPI для `pip --require-hashes`.

    tools/pylibs/hashes.py СПИСОК...   переписывает файлы на месте

Суммы — всех wheel версии для Linux x86-64 и Python 3.12 (glibc) и чистых
wheel; прежние суммы заменяются. Версия без такого wheel — ошибка. Возраст
выпуска печатается: моложе 14 дней не закрепляем.
"""
import concurrent.futures
import datetime
import json
import re
import sys
import urllib.request

PIN = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?==(\S+)")
FRESH_DAYS = 14


def fits(name: str) -> bool:
    python, abi, platform = name.removesuffix(".whl").split("-")[-3:]
    if platform != "any" and not re.search(r"manylinux\w*x86_64|linux_x86_64", platform):
        return False
    if "cp312" in python.split(".") and "cp312" in abi.split("."):
        return True
    if "abi3" in abi.split("."):
        return any(int(v) <= 12 for v in re.findall(r"cp3(\d+)", python))
    return abi == "none" and bool({"py3", "cp312", "py312"} & set(python.split(".")))


def lines(pin: str) -> tuple[list[str], int]:
    name, version = PIN.fullmatch(pin).groups()
    with urllib.request.urlopen(f"https://pypi.org/pypi/{name}/{version}/json", timeout=60) as answer:
        files = json.load(answer)["urls"]
    wheels = [f for f in files if f["packagetype"] == "bdist_wheel" and fits(f["filename"])]
    if not wheels:
        sys.exit(f"{pin}: нет wheel для Linux x86-64 и Python 3.12")
    newest = max(datetime.datetime.fromisoformat(f["upload_time_iso_8601"]) for f in wheels)
    age = (datetime.datetime.now(datetime.UTC) - newest).days
    sums = sorted(f["digests"]["sha256"] for f in wheels)
    return [f"{pin} \\", *(f"    --hash=sha256:{s} \\" for s in sums[:-1]), f"    --hash=sha256:{sums[-1]}"], age


def main() -> None:
    for path in sys.argv[1:]:
        with open(path, encoding="utf8") as f:
            old = f.read().splitlines()
        head = [line for line in old if line.startswith("#")]
        pins = [line.split()[0] for line in old if PIN.match(line)]
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            done = list(pool.map(lines, pins))
        for pin, (_, age) in zip(pins, done):
            if age < FRESH_DAYS:
                print(f"{path}: {pin} выложен {age} дн. назад", file=sys.stderr)
        with open(path, "w", encoding="utf8", newline="\n") as f:
            f.write("\n".join(head + [line for some, _ in done for line in some]) + "\n")


if __name__ == "__main__":
    main()
