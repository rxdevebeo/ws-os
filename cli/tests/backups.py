#!/usr/bin/env python3
"""`wsos backups` без сервера: вместо ssh — сценарий, отдающий архив.

Запуск — cli/tests/backups.rs; программа — в переменной WSOS.
"""

import fcntl
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tarfile
import tempfile
import unittest


class Backups(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.store = self.root / "store"
        self.source = self.root / "source.tar"
        self.ssh = self.root / "ssh"
        self.serve(f"cat {self.source}")

    def serve(self, script):
        self.ssh.write_text(f"#!/bin/sh\n{script}\n")
        self.ssh.chmod(0o755)

    def database(self, rows):
        path = self.root / "new.db"
        path.unlink(missing_ok=True)
        db = sqlite3.connect(path)
        db.execute("CREATE TABLE t (k INTEGER PRIMARY KEY, v TEXT)")
        db.executemany("INSERT INTO t VALUES (?, ?)", [(k, "x" * 200) for k in range(rows)])
        db.commit()
        db.close()
        return path.read_bytes()

    def archive(self, files, links=(), hard=()):
        with tarfile.open(self.source, "w", format=tarfile.GNU_FORMAT) as tar:
            for name, data in files.items():
                entry = tarfile.TarInfo(name)
                entry.size = len(data)
                tar.addfile(entry, io.BytesIO(data))
            for name, target in links:
                entry = tarfile.TarInfo(name)
                entry.type, entry.linkname = tarfile.SYMTYPE, target
                tar.addfile(entry)
            for name, target in hard:
                entry = tarfile.TarInfo(name)
                entry.type, entry.linkname = tarfile.LNKTYPE, target
                tar.addfile(entry)

    def run_tool(self, *args):
        return subprocess.run(
            [os.environ["WSOS"], "backups", *map(str, args)],
            capture_output=True,
            text=True,
            env={**os.environ, "PATH": f"{self.root}:{os.environ['PATH']}"},
        )

    def pull(self, *args):
        return self.run_tool("pull", "box", self.store, *args)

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
        self.age("20200101T000000Z", "29990101T000000Z")
        r = self.run_tool("check", self.store)
        self.assertEqual(r.returncode, 1)
        self.assertIn("from the future", r.stderr)
        self.age("29990101T000000Z", "20200101T000000Z")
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
        self.serve(f'case "$*" in *" db export") cat {self.source} ;; *) exit 1 ;; esac')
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
        self.assertIn("BAD", r.stderr)
        self.assertIn("20200101T000000Z", self.names())
        self.assertEqual(self.run_tool("check", self.store).returncode, 1)

    def test_cut_or_refused_export_leaves_no_copy(self):
        self.archive({".apps/app/note": b"x" * 5000})
        whole = self.source.read_bytes()
        self.serve("echo denied; exit 1")
        r = self.pull()
        self.assertEqual((r.returncode, self.names()), (1, []))
        self.assertIn("denied", r.stderr)
        self.serve(f"cat {self.source}")
        self.assertEqual(self.pull("--max-gib", "0.000001").returncode, 1)
        self.assertEqual(self.names(), [])
        self.assertEqual(list(self.store.glob(".pull-*")), [])
        # Конец потерян, а ssh вернул 0: копия есть, но не годна.
        self.source.write_bytes(whole[:6000])
        r = self.pull()
        self.assertEqual(r.returncode, 1)
        self.assertIn("cut short", r.stderr)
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
            ["new.db", "source.tar", "ssh", "store"],
        )
        self.assertNotIn("\x1b", self.run_tool("list", self.store, "--area", "").stdout)

    def test_old_copies_go_and_bad_ones_do_not_pile_up(self):
        self.archive({".apps/app/note": b"one"})
        steps = ("--last", "2", "--days", "1", "--weeks", "1", "--months", "1")
        for name in ("20200101T000000Z", "20200101T010000Z", "20200101T020000Z"):
            self.assertEqual(self.pull("--last", "9").returncode, 0)
            self.age(next(n for n in self.names() if not n.startswith("2020")), name)
        (self.store / "20200102T000000Z.tar").write_bytes(b"unfinished")
        (self.store / "notes.tar").write_bytes(b"not ours")
        (self.store / ".pull-20200103T000000Z").write_bytes(b"left by a crash")
        r = self.pull(*steps)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("removed by age: 20200101T000000Z", r.stdout)
        left = self.names()
        self.assertNotIn("20200101T000000Z", left)
        self.assertFalse((self.store / "20200101T000000Z.json").exists())
        self.assertIn("20200101T020000Z", left)
        # Непроверенная копия и чужой файл сроком не удаляются.
        self.assertTrue({"20200102T000000Z", "notes"} <= set(left), left)
        self.assertEqual(list(self.store.glob(".pull-*")), [])

    def test_a_copy_with_a_lost_description_is_kept(self):
        self.archive({".apps/app/note": b"one"})
        self.assertEqual(self.pull().returncode, 0)
        self.age(self.names()[0], "20200109T000000Z")
        # Архивы целы, а описания пропали, оборваны или не читаются.
        whole = (self.store / "20200109T000000Z.tar").read_bytes()
        text = (self.store / "20200109T000000Z.json").read_text()
        lost = [f"2020010{n}T000000Z" for n in range(1, 7)]
        for n, name in enumerate(lost):
            (self.store / f"{name}.tar").write_bytes(whole)
            if n % 3:
                (self.store / f"{name}.json").write_text(text[: 40 * (n % 3 - 1)])
        r = self.pull("--last", "1", "--days", "1", "--weeks", "1", "--months", "1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertLessEqual(set(lost), set(self.names()))
        self.assertIn(f"{lost[0]}: kept", r.stderr)
        self.assertIn(f"{lost[0]}  UNKNOWN", self.run_tool("list", self.store).stdout)
        # Хранилище — как у остальных копий каталога.
        self.assertEqual(self.run_tool("verify", self.store).returncode, 0)
        self.assertEqual(json.loads((self.store / f"{lost[0]}.json").read_text())["store"], "data")
        self.age(self.names()[-1], "20200110T000000Z")
        r = self.pull("--last", "1", "--days", "1", "--weeks", "1", "--months", "1")
        self.assertIn(f"removed by age: {lost[0]}", r.stdout)

    def test_verify_does_not_invent_the_store(self):
        self.serve(f'case "$*" in *" db export") cat {self.source} ;; *) exit 1 ;; esac')
        self.archive({"app/note": b"one"})
        self.assertEqual(self.pull("--store", "db").returncode, 0)
        [name] = self.names()
        self.age(name, "20200101T000000Z")
        about = self.store / "20200101T000000Z.json"
        about.unlink()
        for _ in range(2):
            r = self.run_tool("verify", self.store)
            self.assertEqual(r.returncode, 1)
            self.assertIn("not known which store", r.stderr)
            self.assertEqual(json.loads(about.read_text())["store"], "unknown")
        self.assertIn("no good copies", self.run_tool("check", self.store).stderr)
        for store in ("data", "db"):
            r = self.pull("--store", store)
            self.assertEqual(r.returncode, 1)
            self.assertIn("use another directory", r.stderr)

    def test_verify_of_an_empty_directory_is_an_error(self):
        self.store.mkdir()
        r = self.run_tool("verify", self.store)
        self.assertEqual(r.returncode, 1)
        self.assertIn("no copies", r.stderr)

    def test_a_clock_set_back_does_not_cost_the_new_copy(self):
        self.archive({".apps/app/note": b"one"})
        steps = ("--last", "1", "--days", "1", "--weeks", "1", "--months", "1")
        self.assertEqual(self.pull(*steps).returncode, 0)
        self.age(self.names()[0], "29990101T000000Z")
        r = self.pull(*steps)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(self.names()), 2)

    def test_an_export_with_damaged_files_leaves_no_copy(self):
        self.archive({".apps/app/note": b"one"})
        self.assertEqual(self.pull().returncode, 0)
        self.age(self.names()[0], "20200101T000000Z")
        names = self.names()
        self.serve(f"cat {self.source}; exit 1")
        r = self.pull()
        self.assertEqual((r.returncode, self.names()), (1, names))
        self.assertIn("damaged on the server", r.stderr)
        self.assertNotIn("note", r.stderr)

    def test_one_run_per_directory(self):
        self.archive({".apps/app/note": b"one"})
        self.assertEqual(self.pull().returncode, 0)
        names = self.names()
        with open(self.store / ".lock", "w") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            for run in (self.pull, lambda: self.run_tool("verify", self.store)):
                r = run()
                self.assertEqual(r.returncode, 1)
                self.assertIn("another run", r.stderr)
        self.assertEqual(self.names(), names)

    def test_a_name_twice_or_a_full_disk_is_not_a_good_copy(self):
        self.archive({".apps/app/note": b"one"})
        r = self.pull("--reserve-gib", "1000000000")
        self.assertEqual((r.returncode, self.names()), (1, []))
        self.assertIn("almost full", r.stderr)
        self.assertEqual(list(self.store.glob(".pull-*")), [])
        # Второй файл под тем же именем при возврате заменил бы проверенный.
        with tarfile.open(self.source, "a") as tar:
            entry = tarfile.TarInfo(".apps/app/note")
            entry.size = 3
            tar.addfile(entry, io.BytesIO(b"two"))
        r = self.pull()
        self.assertEqual(r.returncode, 1)
        self.assertIn("in the archive twice", r.stderr)
        self.assertEqual(self.run_tool("check", self.store).returncode, 1)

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
            self.assertIn("has changed", r.stderr)
        # Итог проверки видят все, а не только сам `verify`.
        self.assertEqual(self.run_tool("check", self.store).returncode, 1)
        self.assertIn("BAD", self.run_tool("list", self.store).stdout)
        self.age(name, "20200101T000000Z")
        self.assertEqual(self.pull("--last", "1", "--days", "1", "--weeks", "1", "--months", "1").returncode, 0)
        self.age(next(n for n in self.names() if n != "20200101T000000Z"), "20190101T000000Z")
        # Испорченная, хоть и новее, целую не вытесняет.
        self.serve("echo denied; exit 1")
        self.assertEqual(self.pull().returncode, 1)
        self.archive({".apps/app/note": b"three"})
        self.serve(f"cat {self.source}")
        self.assertEqual(self.pull("--last", "2", "--days", "1", "--weeks", "1", "--months", "1").returncode, 0)
        self.assertIn("20190101T000000Z", self.names())
        # Файл вернулся на место — копия снова годна.
        self.archive({".apps/app/note": b"one"})
        path = self.store / "20200101T000000Z.tar"
        path.chmod(0o600)
        path.write_bytes(self.source.read_bytes())
        r = self.run_tool("verify", self.store, "20200101T000000Z")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_one_directory_for_one_store_of_one_server(self):
        self.archive({".apps/app/note": b"one"})
        self.assertEqual(self.pull().returncode, 0)
        [name] = self.names()
        self.age(name, "20200101T000000Z")
        r = self.pull("--store", "db")
        self.assertEqual(r.returncode, 1)
        self.assertIn("keeps copies of /data", r.stderr)
        r = self.run_tool("pull", "other", self.store)
        self.assertEqual(r.returncode, 1)
        self.assertIn("keeps copies of box", r.stderr)
        self.assertEqual(self.names(), ["20200101T000000Z"])
        self.assertEqual(self.run_tool("verify", self.store).returncode, 0)
        r = self.run_tool("pull", "wsos@other", self.store, "--moved")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.age(next(n for n in self.names() if n != "20200101T000000Z"), "20200102T000000Z")
        self.assertEqual(self.run_tool("pull", "other", self.store).returncode, 0)

    def test_the_time_limit_covers_the_journal(self):
        path = self.root / "new.db"
        self.database(10)
        db = sqlite3.connect(path, isolation_level=None)
        db.execute("PRAGMA journal_mode = WAL")
        db.execute("PRAGMA wal_autocheckpoint = 0")
        db.execute("UPDATE t SET v = zeroblob(2000)")
        files = {".apps/app/app.db": path.read_bytes()}
        files[".apps/app/app.db-wal"] = (self.root / "new.db-wal").read_bytes()
        db.close()
        self.archive(files)
        r = self.pull("--db-seconds", "0")
        self.assertEqual(r.returncode, 1)
        self.assertIn("takes too long", r.stderr)


    def test_an_early_end_is_not_a_whole_copy(self):
        """Два нулевых блока посреди архива прячут остальные файлы."""
        self.archive({".apps/app/one": b"1" * 512, ".apps/app/two": b"2" * 512, ".apps/app/three": b"3"})
        data = bytearray(self.source.read_bytes())
        data[1024:2048] = bytes(1024)
        self.source.write_bytes(data)
        r = self.pull()
        self.assertEqual(r.returncode, 1)
        self.assertIn("after the end of the archive", r.stderr)

    @unittest.skipIf(os.geteuid() == 0, "root читает всё")
    def test_an_unreadable_description_is_not_replaced(self):
        self.archive({".apps/app/note": b"one"})
        for name in ("20200101T000000Z", "20200102T000000Z"):
            self.assertEqual(self.pull("--last", "9").returncode, 0)
            self.age(next(n for n in self.names() if not n.startswith("2020")), name)
        about = self.store / "20200102T000000Z.json"
        text = about.read_text()
        path = self.store / "20200102T000000Z.tar"
        path.chmod(0o600)
        self.archive({".apps/app/note": b"two"})
        path.write_bytes(self.source.read_bytes())
        about.chmod(0)
        r = self.run_tool("verify", self.store)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("cannot be read and is left as it is", r.stderr)
        self.assertIn("20200101T000000Z: good", r.stdout)
        about.chmod(0o600)
        self.assertEqual(about.read_text(), text)
        self.assertIn("has changed", self.run_tool("verify", self.store).stderr)

    def test_a_restored_description_does_not_hide_the_server(self):
        self.archive({".apps/app/note": b"one"})
        for name in ("20200101T000000Z", "20200102T000000Z"):
            self.assertEqual(self.pull("--last", "9").returncode, 0)
            self.age(next(n for n in self.names() if not n.startswith("2020")), name)
        (self.store / "20200102T000000Z.json").unlink()
        self.assertEqual(self.run_tool("verify", self.store).returncode, 0)
        r = self.run_tool("pull", "other", self.store)
        self.assertEqual(r.returncode, 1)
        self.assertIn("keeps copies of box", r.stderr)
        self.assertEqual(len(self.names()), 2)
        self.assertEqual(self.run_tool("pull", "other", self.store, "--moved").returncode, 0)

    def test_a_journal_under_a_second_name_is_read(self):
        path = self.root / "new.db"
        self.database(10)
        db = sqlite3.connect(path, isolation_level=None)
        db.execute("PRAGMA journal_mode = WAL")
        db.execute("PRAGMA wal_autocheckpoint = 0")
        db.execute("DELETE FROM t WHERE k < 7")
        files = {
            ".apps/app/a-saved": (self.root / "new.db-wal").read_bytes(),
            ".apps/app/app.db": path.read_bytes(),
        }
        db.close()
        self.archive(files, hard=[(".apps/app/app.db-wal", ".apps/app/a-saved")])
        self.assertEqual(self.pull().returncode, 0)
        [name] = self.names()
        about = json.loads((self.store / f"{name}.json").read_text())
        self.assertEqual(about["files"][".apps/app/app.db"]["rows"], {"t": 3})

    def test_diff_tells_links_apart_and_names_a_bad_copy(self):
        self.archive({".apps/app/a": b"one"}, links=[(".apps/app/l", ".apps/app/a")])
        self.assertEqual(self.pull().returncode, 0)
        self.age(self.names()[0], "20200101T000000Z")
        self.archive({".apps/app/a": b"one"}, hard=[(".apps/app/l", ".apps/app/a")])
        self.assertEqual(self.pull().returncode, 0)
        pair = self.names()
        r = self.run_tool("diff", self.store, *pair)
        self.assertEqual((r.returncode, r.stdout), (0, "changed  .apps/app/l\n"), r.stderr)
        # Описание прежней версии вида ссылки не знает.
        about = self.store / f"{pair[0]}.json"
        whole = json.loads(about.read_text())
        del whole["files"][".apps/app/l"]["hard"]
        about.write_text(json.dumps(whole))
        self.assertEqual(self.run_tool("diff", self.store, *pair).stdout, "")
        # Файл подменили: сравнение по прежней описи не выдаётся за проверенное.
        path = self.store / f"{pair[1]}.tar"
        path.chmod(0o600)
        self.archive({".apps/app/a": b"two"})
        path.write_bytes(self.source.read_bytes())
        self.assertEqual(self.run_tool("verify", self.store, pair[1]).returncode, 1)
        r = self.run_tool("diff", self.store, *pair)
        self.assertEqual(r.returncode, 1)
        self.assertIn(f"{pair[1]} did not pass its check", r.stderr)
        self.assertIn("before the failed check", self.run_tool("list", self.store, "--area", "app").stdout)
        # Описание без списка файлов — не пустая копия.
        del whole["files"]
        about.write_text(json.dumps(whole))
        self.assertIn("no description", self.run_tool("diff", self.store, *pair).stderr)
        size = path.with_name(f"{pair[0]}.tar").stat().st_size // 1024
        self.assertIn(f"{pair[0]}  UNKNOWN  {size} KiB", self.run_tool("list", self.store).stdout)

    def test_a_backup_replaces_the_old_file_only_when_it_is_on_the_disk(self):
        """`wsos backup`: диск отказал при сбросе."""
        code, shim = self.root / "shim.c", self.root / "shim.so"
        code.write_text("#include <errno.h>\nint fsync(int fd) { errno = EIO; return -1; }\n")
        try:
            subprocess.run(["cc", "-shared", "-fPIC", "-o", shim, code], check=True)
        except (OSError, subprocess.CalledProcessError):
            self.skipTest("no C compiler")
        self.archive({".apps/app/note": b"one"})
        out = self.root / "copy.tar"
        env = {**os.environ, "PATH": f"{self.root}:{os.environ['PATH']}"}
        run = lambda **more: subprocess.run(
            [os.environ["WSOS"], "backup", "box", out], capture_output=True, text=True, env={**env, **more}
        )
        r = run()
        self.assertEqual(r.returncode, 0, r.stderr)
        old = out.read_bytes()
        self.archive({".apps/app/note": b"two"})
        r = run(LD_PRELOAD=str(shim))
        self.assertNotEqual(r.returncode, 0, r.stdout)
        self.assertEqual(out.read_bytes(), old)
        self.assertEqual(list(self.root.glob("copy.tar.*")), [])
        self.assertEqual(run().returncode, 0)
        self.assertEqual(out.read_bytes(), self.source.read_bytes())


if __name__ == "__main__":
    unittest.main()
