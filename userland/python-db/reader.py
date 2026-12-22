"""Задание с data_read_only (tools/test-db.sh): чужое /db читается, но ни
изменить, ни заблокировать в нём ничего нельзя. Файлы кладёт app.py."""

import fcntl
import mmap
import os
import sqlite3
import sys

from app import code, expect, read


def rows(uri):
    db = sqlite3.connect(uri, uri=True, timeout=0)
    try:
        return db.execute("SELECT count(*) FROM t").fetchone()[0]
    except sqlite3.OperationalError as e:
        return f"error: {e}"
    finally:
        db.close()


def check(d):
    a = f"{d}/a"
    expect("read", read(a), b"hello")
    fd = os.open(a, os.O_RDONLY | os.O_CREAT)
    denied = {
        "O_WRONLY": lambda: os.open(a, os.O_WRONLY),
        "O_RDWR": lambda: os.open(a, os.O_RDWR),
        "O_TRUNC": lambda: os.open(a, os.O_RDONLY | os.O_TRUNC),
        "O_CREAT": lambda: os.open(f"{d}/new", os.O_RDONLY | os.O_CREAT),
        "truncate": lambda: os.truncate(a, 0),
        "unlink": lambda: os.unlink(a),
        "rename": lambda: os.rename(a, f"{d}/b"),
        "rename from outside": lambda: os.rename("/tmp/mine", f"{d}/b"),
        "mkdir": lambda: os.mkdir(f"{d}/dir"),
        "utime": lambda: os.utime(a, (1, 1)),
        "utime of fd": lambda: os.utime(fd, (1, 1)),
        "flock": lambda: fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB),
        "fcntl": lambda: fcntl.lockf(fd, fcntl.LOCK_SH | fcntl.LOCK_NB),
    }
    for what, call in denied.items():
        expect(f"{d}: {what}", code(call), "EACCES")
    # Открыть заново через дескриптор ядро не даёт никому (ENOENT).
    if code(os.open, f"/proc/self/fd/{fd}", os.O_RDWR) == "ok":
        raise AssertionError(f"{d}: reopened for writing")
    expect("mkdir twice", code(os.mkdir, d), "EEXIST")
    expect("unlock", code(fcntl.flock, fd, fcntl.LOCK_UN), "ok")
    expect("access", (os.access(a, os.R_OK), os.access(a, os.W_OK)), (True, False))
    # Общего отображения в /db нет ни у кого.
    expect("shared mapping", code(mmap.mmap, fd, 5, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE), "ENODEV")
    os.close(fd)
    # Блокировок нет — SQLite читает только базу, которая не меняется.
    expect("sqlite", str(rows(f"file:{d}/ten.db?mode=ro"))[:6], "error:")
    expect("sqlite immutable", rows(f"file:{d}/ten.db?immutable=1"), 10)


open("/tmp/mine", "w").close()
try:
    check("/db/shared")
    # app держит блокировку своего кода; к другой программе она не относится.
    with open("/app/app.py") as f:
        expect("flock of a release file", code(fcntl.flock, f, fcntl.LOCK_EX | fcntl.LOCK_NB), "ok")
except (AssertionError, OSError) as e:
    sys.exit(f"reader: {e}")
print("reader: only reads", flush=True)
