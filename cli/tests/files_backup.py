#!/usr/bin/env python3
"""`tools/files-backup.py` без сервера: вместо ssh — сценарий со списком и архивом.

Запуск — cli/tests/files_backup.rs; скрипт — в переменной SCRIPT.
"""

import io
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest


class Copies(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.store = self.root / "store"
        self.ssh = self.root / "ssh"
        self.files = {}
        self.damaged = set()

    def key(self, name):
        number, data = self.files[name]
        return f"{number:x}-{number * 7:x}-{len(data):x}"

    def put(self, name, number, data):
        self.files[name] = number, data

    def serve(self, cut=None, code=None):
        """Сервер с нынешними файлами; `cut` — сколько байт архива он отдаст."""
        lines = [f"{self.key(n)} {len(d)} 1 {n}" for n, (_, d) in self.files.items()]
        (self.root / "list").write_text("\n".join([*lines, f"end {len(lines)}"]) + "\n")
        # Размеры: заголовок и дополненные данные каждой записи.
        self.ends = {}
        with tarfile.open(self.root / "tar", "w", format=tarfile.GNU_FORMAT) as tar:
            for name, (_, data) in self.files.items():
                entry = tarfile.TarInfo(self.key(name))
                bad = name in self.damaged
                entry.size = len(data)
                tar.addfile(entry, io.BytesIO(bytes(len(data)) if bad else data))
                self.ends[name] = tar.offset
                if bad:
                    tar.addfile(tarfile.TarInfo(self.key(name) + ".damaged"))
        if cut is not None:
            with open(self.root / "tar", "r+b") as f:
                f.truncate(cut)
        code = code if code is not None else int(bool(self.damaged))
        self.ssh.write_text(
            f'#!/bin/sh\ncase "$*" in *"files list") cat {self.root}/list ;;\n'
            f"*) cat {self.root}/tar; exit {code} ;; esac\n"
        )
        self.ssh.chmod(0o755)

    def run_tool(self, *args):
        return subprocess.run(
            [sys.executable, "-I", os.environ["SCRIPT"], *map(str, args)], capture_output=True, timeout=60
        )

    def pull(self, *args):
        return self.run_tool("pull", "box", self.store, "--ssh", self.ssh, *args)

    def names(self):
        return sorted(p.stem for p in self.store.glob("*.list"))

    def objects(self):
        return sorted(p.name for p in (self.store / "objects").iterdir())

    def age(self, new):
        """Последняя копия становится копией от `new`."""
        (self.store / f"{self.names()[-1]}.list").rename(self.store / f"{new}.list")

    def content(self, *args):
        r = self.run_tool("tar", self.store, *args)
        self.assertEqual(r.returncode, 0, r.stderr)
        with tarfile.open(fileobj=io.BytesIO(r.stdout)) as tar:
            return {e.name: tar.extractfile(e).read() for e in tar}, r.stderr.decode()

    def test_a_partial_copy_does_not_replace_a_whole_one(self):
        self.put("a", 1, b"one")
        self.put("b", 2, b"two")
        self.serve()
        self.assertEqual(self.pull().returncode, 0)
        self.age("20200101T000000Z")
        # Новый файл повреждён на диске сервера, а прежний `b` удалён.
        del self.files["b"]
        self.put("c", 3, b"three")
        self.damaged = {"c"}
        for _ in range(2):
            self.serve()
            r = self.pull("--days", "1")
            self.assertEqual(r.returncode, 1)
            self.assertIn("(1): c", r.stderr.decode())
        self.assertIn("20200101T000000Z", self.names())
        self.assertEqual(self.objects(), ["1-7-3", "2-e-3"])
        out = self.run_tool("list", self.store).stdout.decode().splitlines()
        self.assertEqual(["НЕПОЛНАЯ" in line for line in out], [False] + [True] * (len(out) - 1))
        files, said = self.content()
        self.assertEqual(files, {"a": b"one", "b": b"two"})
        self.assertIn("20200101T000000Z", said)
        self.assertEqual(self.content(self.names()[-1])[0], {"a": b"one"})
        # Сервер снова цел: полная копия — новая, старые уходят по сроку.
        self.damaged = set()
        (self.store / "damaged").unlink()
        self.serve()
        self.assertEqual(self.pull("--days", "1").returncode, 0)
        self.assertNotIn("20200101T000000Z", self.names())
        self.assertEqual(self.content(), ({"a": b"one", "c": b"three"}, ""))

    def test_a_break_before_the_mark_does_not_keep_the_zeros(self):
        self.put("a", 1, b"one")
        self.put("b", 2, b"two")
        self.damaged = {"a", "b"}
        for name in ("a", "b"):
            self.serve()
            self.serve(cut=self.ends[name], code=255)
            r = self.pull()
            self.assertEqual(r.returncode, 1, name)
            self.assertEqual((self.names(), self.objects()), ([], []), name)
        self.serve()
        self.assertEqual(self.pull().returncode, 1)
        self.assertEqual(self.objects(), [])

    def test_content_of_another_length_is_not_whole(self):
        self.put("a", 1, b"one")
        self.serve()
        self.assertEqual(self.pull("--days", "100000").returncode, 0)
        self.age("20200101T000000Z")
        self.put("b", 2, b"two")
        self.serve()
        self.assertEqual(self.pull("--days", "100000").returncode, 0)
        path = self.store / "objects" / self.key("b")
        path.write_bytes(b"t")
        out = self.run_tool("list", self.store).stdout.decode().splitlines()
        self.assertEqual(["НЕПОЛНАЯ" in line for line in out], [False, True])
        # Без имени — последняя целая, с именем — отказ, а не короткий файл.
        self.assertEqual(self.content()[0], {"a": b"one"})
        self.assertEqual(self.run_tool("tar", self.store, self.names()[-1]).returncode, 1)
        self.assertEqual(self.pull("--days", "100000").returncode, 0)
        self.assertEqual(path.read_bytes(), b"two")

    def test_old_content_stays_while_an_archive_is_made(self):
        big = bytes(4 << 20)
        self.put("a", 1, big)
        self.put("b", 2, b"two")
        self.serve()
        self.assertEqual(self.pull().returncode, 0)
        self.age("20200101T000000Z")
        # Канал полон: сборка стоит на первом файле.
        tar = subprocess.Popen(
            [sys.executable, "-I", os.environ["SCRIPT"], "tar", str(self.store)], stdout=subprocess.PIPE
        )
        self.addCleanup(tar.stdout.close)
        self.addCleanup(tar.kill)
        head = tar.stdout.read(512)
        self.files = {}
        self.put("c", 3, b"three")
        self.serve()
        r = self.pull("--days", "1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("собирают архив", r.stdout.decode())
        with tarfile.open(fileobj=io.BytesIO(head + tar.stdout.read())) as made:
            self.assertEqual([e.size for e in made], [len(big), 3])
        self.assertEqual(tar.wait(timeout=30), 0)
        self.assertEqual(self.pull("--days", "1").returncode, 0)
        self.assertEqual(self.objects(), [self.key("c")])

    def test_content_is_on_the_disk_before_its_list(self):
        self.put("a", 1, b"one")
        self.serve()
        # Порядок сбросов и переименований: имена вместо дескрипторов.
        spy = (
            "import os, runpy, sys\n"
            "sync, move = os.fsync, os.replace\n"
            "def fsync(fd):\n"
            "    print('sync', os.path.basename(os.readlink(f'/proc/self/fd/{fd}')), file=sys.stderr)\n"
            "    sync(fd)\n"
            "def replace(a, b):\n"
            "    print('move', os.path.basename(b), file=sys.stderr)\n"
            "    move(a, b)\n"
            "os.fsync, os.replace = fsync, replace\n"
            "sys.argv = sys.argv[1:]\n"
            "runpy.run_path(sys.argv[0])\n"
        )
        args = [os.environ["SCRIPT"], "pull", "box", self.store, "--ssh", self.ssh]
        r = subprocess.run([sys.executable, "-I", "-c", spy, *map(str, args)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        steps = r.stderr.splitlines()
        [name] = self.names()
        content, names = steps.index(f"move {self.key('a')}"), steps.index("sync objects")
        self.assertLess(content, names)
        self.assertLess(names, steps.index(f"move {name}.list"))

    def test_only_partial_copies_are_named(self):
        self.put("a", 1, b"one")
        self.put("b", 2, b"two")
        self.damaged = {"b"}
        self.serve()
        self.assertEqual(self.pull().returncode, 1)
        r = self.run_tool("tar", self.store)
        self.assertEqual(r.returncode, 1)
        [name] = self.names()
        self.assertIn(name, r.stderr.decode())
        self.assertEqual(self.content(name)[0], {"a": b"one"})


if __name__ == "__main__":
    unittest.main()
