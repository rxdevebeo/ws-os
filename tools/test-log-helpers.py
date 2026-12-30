#!/usr/bin/env python3
"""tools/log.sh и его место в сценариях, без QEMU.

`log_lacks` ждёт, пока лог затихнет, — до 90 с. В цикле, который сам раз в
секунду ждёт события, это растягивает каждый круг: фаззер системных вызовов с
шумным логом не укладывался в предел задачи. Там нужен `log_lacks_now`."""
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
OPEN = re.compile(r"^(\s*)(for|while|until)\b(.*)\bdo\s*$")


def waits_in_loops(text):
    """Номера строк с log_lacks в цикле, у которого есть своя пауза."""
    loops, found = [], []
    for number, line in enumerate(text.splitlines(), 1):
        if opened := OPEN.match(line):
            # `for случай in …` — перебор, а не ожидание: пауза там — часть случая.
            cases = opened[2] == "for" and not opened[3].lstrip().startswith("((")
            loops.append({"indent": opened[1], "cases": cases, "sleeps": False, "lines": []})
        elif loops and re.match(rf"^{loops[-1]['indent']}done\b", line):
            loop = loops.pop()
            if loop["sleeps"] and not loop["cases"]:
                found += loop["lines"]
        elif loops and re.match(r"^\s*sleep\b", line):
            loops[-1]["sleeps"] = True
        elif loops and re.search(r"\blog_lacks\b", line):
            loops[-1]["lines"].append(number)
    return sorted(found)


def self_test():
    wait = "for ((i = 0; i < 9; i++)); do\n    log_lacks x || fail y\n    sleep 1\ndone\n"
    assert waits_in_loops(wait) == [2]
    assert waits_in_loops(wait.replace("log_lacks", "log_lacks_now")) == []
    assert waits_in_loops(wait.replace("((i = 0; i < 9; i++))", "a in 1 2")) == []


def helpers():
    """log_lacks_now отвечает сразу и при шумном логе."""
    with tempfile.TemporaryDirectory() as work:
        log = Path(work, "log")
        script = """
            log=$1; source "$2/log.sh"
            (while :; do echo noise >>"$log"; sleep 0.1; done) & noise=$!
            trap 'kill $noise' EXIT
            sleep 0.3
            log_lacks_now panicked || exit 1
            echo 'panicked at' >>"$log"
            ! log_lacks_now panicked || exit 2
        """
        started = time.monotonic()
        code = subprocess.run(["bash", "-c", script, "bash", log, TOOLS], stdout=subprocess.DEVNULL).returncode
        assert code == 0, f"log_lacks_now: код {code}"
        assert time.monotonic() - started < 5, "log_lacks_now ждёт затихания лога"


def waiting():
    """wait_log ждёт не меньше 90 с, считает строки и не ждёт остановленную машину."""
    with tempfile.TemporaryDirectory() as work:
        log = Path(work, "log")
        script = """
            log=$1; source "$2/log.sh"
            (sleep 3; echo ready >>"$log"; sleep 1; echo ready >>"$log") &
            wait_log ready 1 || exit 1
            wait_log ready 1 2 || exit 2
            sleep 0 & qemu=$!; wait $qemu
            wait_log ready 1 || exit 3
            ! wait_log nothing 600 || exit 4
        """
        started = time.monotonic()
        code = subprocess.run(["bash", "-c", script, "bash", log, TOOLS], stdout=subprocess.DEVNULL).returncode
        assert code == 0, f"wait_log: код {code}"
        assert time.monotonic() - started < 30, "wait_log ждёт остановленную машину"


self_test()
helpers()
waiting()
bad = [
    f"{path.name}:{number}"
    for path in sorted(TOOLS.glob("*.sh"))
    for number in waits_in_loops(path.read_text(encoding="utf-8"))
]
if bad:
    sys.exit("log_lacks в цикле ожидания, нужен log_lacks_now: " + ", ".join(bad))
print("ok   log helpers")
