#!/usr/bin/env python3
"""tools/backups.py без машины: вместо ssh — сценарий, отдающий архив."""

import datetime
import importlib.util
import io
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import unittest

TOOL = Path(__file__).with_name("backups.py")
spec = importlib.util.spec_from_file_location("backups", TOOL)
backups = importlib.util.module_from_spec(spec)
spec.loader.exec_module(backups)
UTC = datetime.timezone.utc


class Backups(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.store = self.root / "store"
        self.source = self.root / "source.tar"
        self.ssh = self.root / "ssh.sh"
        self.ssh.write_text(f"cat {self.source}\n")

    def database(self, rows):
        path = self.root / "new.db"
        path.unlink(missing_ok=True)
        db = sqlite3.connect(path)
        db.execute("CREATE TABLE t (k INTEGER PRIMARY KEY, v TEXT)")
        db.executemany("INSERT INTO t VALUES (?, ?)", [(k, "x" * 200) for k in range(rows)])
        db.commit()
        db.close()
        return path.read_bytes()

    def archive(self, files, links=()):
        with tarfile.open(self.source, "w", format=tarfile.GNU_FORMAT) as tar:
            for name, data in files.items():
                entry = tarfile.TarInfo(name)
                entry.size = len(data)
                tar.addfile(entry, io.BytesIO(data))
            for name, target in links:
                entry = tarfile.TarInfo(name)
                entry.type, entry.linkname = tarfile.SYMTYPE, target
                tar.addfile(entry)

    def run_tool(self, *args):
        return subprocess.run(
            [sys.executable, "-I", str(TOOL), *map(str, args)], capture_output=True, text=True
        )

    def pull(self, *args):
        return self.run_tool("pull", "box", self.store, "--ssh", f"sh {self.ssh}", *args)

    def names(self):
        return sorted(p.stem for p in self.store.glob("*.tar"))

    def age(self, name, new):
        for end in (".tar", ".json"):
            (self.store / (name + end)).rename(self.store / (new + end))

    def test_good_copy_and_diff(self):
        self.archive({".apps/app/app.db": self.database(10), ".apps/side/note": b"one"})
        r = self.pull()
        self.assertEqual(r.returncode, 0, r.stderr)
        [name] = self.names()
        about = json.loads((self.store / f"{name}.json").read_text())
        self.assertEqual(about["files"][".apps/app/app.db"]["rows"], {"t": 10})
        self.assertEqual((self.store / f"{name}.tar").stat().st_mode & 0o777, 0o400)
        self.assertEqual(self.run_tool("check", self.store).returncode, 0)
        self.age(name, "20200101T000000Z")
        self.assertEqual(self.run_tool("check", self.store).returncode, 1)
        self.archive({".apps/app/app.db": self.database(4), ".apps/side/note": b"one"})
        self.assertEqual(self.pull().returncode, 0)
        old, new = self.names()
        out = self.run_tool("diff", self.store, old, new).stdout
        self.assertIn("t: 10 → 4", out)
        self.assertNotIn("note", out)
        out = self.run_tool("list", self.store, "--area", "side").stdout
        self.assertIn(".apps/side/note", out)
        self.assertNotIn("app.db", out)

    def test_database_store(self):
        """Копия /db: области — в корне, журнал отката рядом с базой."""
        self.ssh.write_text(f'case "$*" in *" db export") cat {self.source} ;; *) exit 1 ;; esac\n')
        # Откат ещё не дописан: без журнала в базе чужие страницы.
        path = self.root / "new.db"
        self.database(500)
        db = sqlite3.connect(path, isolation_level=None)
        db.execute("PRAGMA cache_size = 5")
        db.execute("PRAGMA cache_spill = 5")
        db.execute("BEGIN")
        db.execute("UPDATE t SET v = zeroblob(400)")
        db.execute("DELETE FROM t WHERE k < 300")
        files = {"app/app.db": path.read_bytes(), "side/note": b"one"}
        files["app/app.db-journal"] = (self.root / "new.db-journal").read_bytes()
        db.close()
        self.archive(files)
        r = self.pull("--store", "db")
        self.assertEqual(r.returncode, 0, r.stderr)
        [name] = self.names()
        out = self.run_tool("list", self.store, "--area", "app").stdout
        self.assertIn("app/app.db ", out)
        self.assertNotIn("note", out)
        self.assertEqual(self.run_tool("verify", self.store, name).returncode, 0)
        self.assertEqual(json.loads((self.store / f"{name}.json").read_text())["store"], "db")

    def test_bad_copies_do_not_replace_good_ones(self):
        self.archive({".apps/app/app.db": self.database(500)})
        self.assertEqual(self.pull().returncode, 0)
        [good] = self.names()
        self.age(good, "20200101T000000Z")
        data = bytearray(self.database(500))
        data[4096 * 3 : 4096 * 4] = b"\xff" * 4096
        self.archive({".apps/app/app.db": bytes(data)})
        r = self.pull("--last", "1", "--days", "1", "--weeks", "1", "--months", "1")
        self.assertEqual(r.returncode, 1)
        self.assertIn("НЕ ГОДНА", r.stderr)
        self.assertIn("20200101T000000Z", self.names())
        self.assertEqual(self.run_tool("check", self.store).returncode, 1)

    def test_cut_or_refused_export_leaves_no_copy(self):
        self.archive({".apps/app/note": b"x" * 5000})
        whole = self.source.read_bytes()
        self.ssh.write_text("echo denied; exit 1\n")
        r = self.pull()
        self.assertEqual((r.returncode, self.names()), (1, []))
        self.assertIn("denied", r.stderr)
        self.ssh.write_text(f"cat {self.source}\n")
        self.assertEqual(self.pull("--max-gib", "0.000001").returncode, 1)
        self.assertEqual(self.names(), [])
        self.assertEqual(list(self.store.glob(".pull-*")), [])
        # Конец потерян, а ssh вернул 0: копия есть, но не годна.
        self.source.write_bytes(whole[:6000])
        r = self.pull()
        self.assertEqual(r.returncode, 1)
        self.assertIn("оборван", r.stderr)
        self.assertEqual(self.run_tool("check", self.store).returncode, 1)

    def test_hostile_names_stay_in_the_archive(self):
        outside = self.root / "outside"
        self.archive(
            {"../../outside": self.database(1), str(outside): self.database(1), "a\x1b[31m": b"x"},
            links=[(".apps/app/l", "/etc/passwd"), (".apps/app/d", "..")],
        )
        self.assertEqual(self.pull().returncode, 0)
        self.assertFalse(outside.exists())
        self.assertEqual(
            sorted(p.name for p in self.root.iterdir()),
            ["new.db", "source.tar", "ssh.sh", "store"],
        )
        self.assertNotIn("\x1b", self.run_tool("list", self.store, "--area", "").stdout)

    def test_changed_file_is_noticed(self):
        self.archive({".apps/app/note": b"one"})
        self.assertEqual(self.pull().returncode, 0)
        [name] = self.names()
        self.assertEqual(self.run_tool("verify", self.store).returncode, 0)
        path = self.store / f"{name}.tar"
        path.chmod(0o600)
        self.archive({".apps/app/note": b"two"})
        path.write_bytes(self.source.read_bytes())
        for _ in range(2):
            r = self.run_tool("verify", self.store)
            self.assertEqual(r.returncode, 1)
            self.assertIn("изменился", r.stderr)

    def test_steps(self):
        start = datetime.datetime(2026, 1, 1, 3, tzinfo=UTC)
        times = [start + datetime.timedelta(hours=12 * n) for n in range(2 * 300)]
        keep = sorted(backups.kept(times, 1, 7, 4, 6))
        self.assertEqual(keep[-1], times[-1])
        self.assertEqual(len({t.date() for t in keep[-7:]}), 7)
        self.assertEqual(len({(t.year, t.month) for t in keep}), 6)
        self.assertLessEqual(len(keep), 7 + 4 + 6)
        # Ежедневное прореживание оставляет ту же историю, что и разовое.
        state = []
        for t in times:
            state = sorted(backups.kept(state + [t], 1, 7, 4, 6))
        self.assertEqual(len({(t.year, t.month) for t in state}), 6)
        self.assertEqual(state[-7:], keep[-7:])
        # Несколько копий за день: последние остаются все.
        self.assertEqual(sorted(backups.kept(times[:4], 3, 1, 1, 1)), times[1:4])
        # Выгрузка стояла год: прежние копии на месте.
        late = times[-1] + datetime.timedelta(days=365)
        self.assertGreaterEqual(len(backups.kept(state + [late], 1, 7, 4, 6)), len(state) - 3)


if __name__ == "__main__":
    unittest.main()
