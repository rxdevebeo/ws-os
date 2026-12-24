"""Query for `wsos sql --db`: sql.py QUERY_BYTES SECONDS MAX_ANSWER.

stdin is the query and then the database, a copy out of a snapshot. Prints rows
like `mariadb --batch`. The database was written by a program of the server and
is not trusted: nothing but reading is allowed, and nothing outside the copy.
"""
import itertools
import os
import sqlite3
import sys
import tempfile
import time

size, seconds, most = (int(a) for a in sys.argv[1:4])
query = sys.stdin.buffer.read(size).decode()
data = sys.stdin.buffer.read()
# SELECT, a column, a function, WITH RECURSIVE; SQLite numbers them in sqlite3.h.
READS = {21, 20, 31, 33}
PRAGMAS = {
    "collation_list", "data_version", "foreign_key_check", "foreign_key_list", "index_info", "index_list",
    "index_xinfo", "integrity_check", "quick_check", "table_info", "table_list", "table_xinfo",
}
denied = False


def allow(action, first, second, *_):
    global denied
    if action == 31 and (second or "").lower() == "load_extension":
        ok = False
    else:
        ok = action in READS or action == 19 and (first or "").lower() in PRAGMAS
    denied = denied or not ok
    return sqlite3.SQLITE_OK if ok else sqlite3.SQLITE_DENY


def load():
    db = sqlite3.connect(":memory:", isolation_level=None)
    if hasattr(db, "deserialize"):
        db.deserialize(data)
        return db
    # Python before 3.11: a file whose name is gone as soon as it is open.
    with tempfile.TemporaryDirectory(prefix="wsos-sql-") as home:
        path = os.path.join(home, "copy.db")
        with open(path, "xb") as f:
            f.write(data)
        db = sqlite3.connect(path, isolation_level=None)
        db.execute("SELECT count(*) FROM sqlite_master").fetchone()
    return db


def statements(text):
    start = at = 0
    while (at := text.find(";", at) + 1) > 0:
        if sqlite3.complete_statement(text[start:at]):
            yield text[start:at]
            start = at
    if text[start:].strip():
        yield text[start:]


def cell(value):
    if value is None:
        return "NULL"
    if isinstance(value, bytes):
        return "x'" + value.hex() + "'"
    text = str(value)
    for a, b in (("\\", "\\\\"), ("\t", "\\t"), ("\n", "\\n"), ("\0", "\\0")):
        text = text.replace(a, b)
    return text


def main():
    global data
    db = load()
    room = len(data) + (1 << 29)
    data = b""
    db.text_factory = lambda b: b.decode(errors="replace")
    for pragma in ("trusted_schema = OFF", "temp_store = MEMORY", f"hard_heap_limit = {room}", "query_only = ON"):
        db.execute("PRAGMA " + pragma)
    until = time.monotonic() + seconds
    db.set_progress_handler(lambda: time.monotonic() > until, 10_000)
    db.set_authorizer(allow)
    out, left = sys.stdout.buffer, most
    for statement in statements(query):
        rows = db.execute(statement)
        if rows.description is None:
            continue
        names = [c[0] for c in rows.description]
        for row in itertools.chain([names], rows):
            line = ("\t".join(map(cell, row)) + "\n").encode(errors="replace")
            left -= len(line)
            if left < 0:
                out.flush()
                sys.exit(f"the answer is cut: more than {most >> 10} KiB (add LIMIT)")
            out.write(line)
    out.flush()


try:
    main()
except MemoryError:
    sys.exit("the query needs too much memory")
except (sqlite3.Error, sqlite3.Warning) as e:
    sys.stdout.flush()
    if denied:
        sys.exit(f"{e}: the query runs in a copy out of a snapshot and may only read")
    if str(e) == "interrupted":
        sys.exit(f"stopped after {seconds} s")
    sys.exit(str(e))
