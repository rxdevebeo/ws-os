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
    db.execute("INSERT INTO nokey VALUES ('a'), ('b')")
    db.execute("CREATE TABLE last (v)")
    # Проверка базы: индексы, свободные страницы, служебная таблица.
    db.execute("CREATE TABLE keyed (id INTEGER PRIMARY KEY AUTOINCREMENT, a TEXT UNIQUE, b)")
    db.executemany("INSERT INTO keyed (a, b) VALUES (?, ?)", ((f"ключ {i}" * 9, i % 7) for i in range(4000)))
    db.execute("CREATE INDEX part ON keyed (b) WHERE b > 3")
    db.execute("CREATE INDEX expression ON keyed (length(a), b DESC)")
    # Значения индекса против таблицы: чужие регистр и число, DEFAULT, вычисляемый столбец.
    db.execute("CREATE TABLE odd (r REAL UNIQUE, t TEXT, n NUMERIC, g AS (n + 1) UNIQUE, i INTEGER PRIMARY KEY)")
    db.executemany(
        "INSERT INTO odd (r, t, n) VALUES (?, ?, ?)",
        ((i if i % 2 else i + 0.5, f"Я{i}", str(i) if i % 3 else None if i % 5 else i / 7) for i in range(-300, 900)),
    )
    db.execute("ALTER TABLE odd ADD COLUMN late DEFAULT 'x'")
    db.execute("CREATE INDEX many ON odd (\"T\" COLLATE NOCASE DESC, r, n, i, late, abs(n), g)")
    db.execute("CREATE TABLE big_numbers (x REAL PRIMARY KEY, b BLOB UNIQUE)")
    db.executemany("INSERT INTO big_numbers VALUES (?, ?)", ((10.0**i, b"\0" * i) for i in range(40)))
    db.execute("CREATE VIEW seen AS SELECT a FROM keyed")
    db.execute("DELETE FROM keyed WHERE id % 3 = 0 OR id < 900")
    db.execute("ALTER TABLE users ADD COLUMN late INT DEFAULT 5")
    db.execute("UPDATE users SET late = 7 WHERE id = 4321")
    db.commit()


for name, pragmas in {
    "plain": [],
    "wal": ["journal_mode = WAL", "wal_autocheckpoint = 0"],
    "utf16": ["encoding = 'UTF-16le'", "page_size = 512"],
    "wide": ["page_size = 65536"],
    "vacuum": ["auto_vacuum = FULL", "page_size = 1024"],
    "journal": ["cache_size = 5", "cache_spill = 5"],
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
    if name == "journal":
        # Запись посреди дела: в базе уже новые страницы, прежние — в журнале.
        db.execute("UPDATE keyed SET a = a || 'x', b = zeroblob(300)")
        db.execute("DELETE FROM users WHERE id < 3000")
        for tail in ("", "-journal"):
            shutil.copy(path + tail, path + tail + ".copy")
        db.rollback()
    db.close()
    if name in ("wal", "journal"):
        for tail in ("", "-wal" if name == "wal" else "-journal"):
            os.replace(path + tail + ".copy", path + tail)
