"""Базы для теста `wsos data` (cli/src/data.rs): sqlite.py КАТАЛОГ."""
import os
import shutil
import sqlite3
import sys


def fill(db):
    db.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, note, x REAL)")
    db.executemany(
        "INSERT INTO users VALUES (?, ?, ?, ?)",
        ((i, f"имя {i}", "я" * 100_000 if i == 5000 else None, -1.5) for i in range(1, 5001)),
    )
    db.execute("CREATE TABLE big (k INTEGER PRIMARY KEY, v BLOB)")
    db.execute("INSERT INTO big VALUES (-9000000000, x'00ff')")
    db.execute("CREATE TABLE nokey (k TEXT PRIMARY KEY) WITHOUT ROWID")
    db.execute("CREATE TABLE last (v)")
    db.execute("ALTER TABLE users ADD COLUMN late INT DEFAULT 5")
    db.execute("UPDATE users SET late = 7 WHERE id = 4321")
    db.commit()


for name, pragmas in {
    "plain": [],
    "wal": ["journal_mode = WAL", "wal_autocheckpoint = 0"],
    "utf16": ["encoding = 'UTF-16le'", "page_size = 512"],
    "wide": ["page_size = 65536"],
}.items():
    path = os.path.join(sys.argv[1], f"{name}.db")
    db = sqlite3.connect(path)
    for pragma in pragmas:
        db.execute(f"PRAGMA {pragma}")
    fill(db)
    if name == "wal":
        db.execute("INSERT INTO last VALUES ('committed last')")
        db.commit()
        # Закрытие убрало бы журнал: берём копию открытой базы.
        for tail in ("", "-wal"):
            shutil.copy(path + tail, path + tail + ".copy")
    db.close()
    if name == "wal":
        for tail in ("", "-wal"):
            os.replace(path + tail + ".copy", path + tail)
