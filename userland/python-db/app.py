"""Программа проверки хранилища /db (tools/test-db.sh): правила POSIX, запись
по любому месту, SQLite, база больше памяти. Только стандартная библиотека."""

import errno
import fcntl
import hashlib
import json
import os
import random
import socket
import sqlite3
import struct
import sys
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

ROOT = "/db"
PAGE = 4096


def code(call, *args, **kwargs):
    try:
        call(*args, **kwargs)
    except OSError as e:
        return errno.errorcode.get(e.errno, e.errno)
    return "ok"


def expect(what, got, want):
    if got != want:
        raise AssertionError(f"{what}: {got!r}, want {want!r}")


def write(path, data, flags=0):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | flags)
    try:
        while data:
            data = data[os.write(fd, data):]
    finally:
        os.close(fd)


def read(path):
    with open(path, "rb", buffering=0) as f:
        return f.read()


def rules(_):
    d = f"{ROOT}/rules"
    os.mkdir(d)
    expect("mkdir twice", code(os.mkdir, d), "EEXIST")
    expect("no parent", code(write, f"{d}/no/x", b"1"), "ENOENT")
    a, b = f"{d}/a", f"{d}/b"
    expect("no file", code(os.open, a, os.O_RDWR), "ENOENT")
    write(a, b"hello world")
    expect("file as a directory", code(os.stat, f"{a}/x"), "ENOTDIR")
    # Путь с / в конце — только каталог, как в Linux.
    expect("stat of file/", code(os.stat, f"{a}/"), "ENOTDIR")
    expect("lstat of file/", code(os.lstat, f"{a}/"), "ENOTDIR")
    expect("open of file/", code(os.open, f"{a}/", os.O_RDWR), "ENOTDIR")
    expect("unlink of file/", code(os.unlink, f"{a}/"), "ENOTDIR")
    expect("rename of file/", code(os.rename, f"{a}/", b), "ENOTDIR")
    expect("rename to file/", code(os.rename, a, f"{b}/"), "ENOTDIR")
    expect("still there", read(a), b"hello world")
    expect("stat of dir/", code(os.stat, f"{d}/"), "ok")
    expect("O_EXCL", code(os.open, a, os.O_CREAT | os.O_EXCL | os.O_RDWR), "EEXIST")
    expect("directory for writing", code(os.open, d, os.O_RDWR), "EISDIR")
    expect("unlink of a directory", code(os.unlink, d), "EISDIR")
    expect("rmdir of a full one", code(os.rmdir, d), "ENOTEMPTY")
    expect("rmdir of a file", code(os.rmdir, a), "ENOTDIR")
    expect("symlink", code(os.symlink, a, f"{d}/link"), "EPERM")
    expect("rename outside", code(os.rename, a, "/tmp/a"), "EXDEV")

    fd = os.open(a, os.O_RDWR)
    expect("pread", os.pread(fd, 5, 6), b"world")
    expect("pwrite", os.pwrite(fd, b"W", 6), 1)
    expect("seek and read", (os.lseek(fd, 6, 0), os.read(fd, 100)), (6, b"World"))
    expect("read at the end", os.read(fd, 100), b"")
    # Блокировка от конца файла (11 байт): последний байт занят, прежний — нет.
    fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB, 1, -1, os.SEEK_END)
    near = os.open(a, os.O_RDWR)
    ofd = lambda start: code(fcntl.fcntl, near, 37, struct.pack("hhqqi4x", fcntl.F_WRLCK, 0, start, 1, 0))
    expect("lock from the end", (ofd(9), ofd(10)), ("ok", "EAGAIN"))
    os.close(near)
    expect("preadv", os.preadv(fd, [x := bytearray(3), y := bytearray(30)], 1), 10)
    expect("preadv data", bytes(x + y[:7]), b"ello World")
    expect("pwritev", os.pwritev(fd, [b"ab", b"", b"cd"], 9000), 4)
    expect("hole", os.pread(fd, 9000, 11), b"\0" * 8989 + b"abcd")
    os.ftruncate(fd, 5)
    os.ftruncate(fd, 20)
    expect("shrink and grow", os.pread(fd, 100, 0), b"hello" + b"\0" * 15)
    os.posix_fallocate(fd, 0, 10000)
    expect("fallocate", os.fstat(fd).st_size, 10000)
    os.ftruncate(fd, 5)
    # Открытый файл живёт без имени, а его место занимает новый.
    write(b, b"new")
    os.rename(b, a)
    expect("replaced but open", os.pread(fd, 10, 0), b"hello")
    expect("the new one", read(a), b"new")
    os.pwrite(fd, b"J", 0)
    os.fsync(fd)
    expect("write without a name", os.pread(fd, 10, 0), b"Jello")
    here, there = socket.socketpair()
    os.pwrite(fd, bytes(range(250)) * 40, 5)
    whole = os.pread(fd, 20000, 0)
    os.lseek(fd, 3, 0)
    expect("sendfile from the position", (os.sendfile(here.fileno(), fd, None, 5000), os.lseek(fd, 0, 1)), (5000, 5003))
    expect("its bytes", there.recv(5000, socket.MSG_WAITALL), whole[3:5003])
    expect("sendfile from a place", (os.sendfile(here.fileno(), fd, 4090, 1 << 20), os.lseek(fd, 0, 1)), (len(whole) - 4090, 5003))
    expect("its bytes", there.recv(len(whole) - 4090, socket.MSG_WAITALL), whole[4090:])
    expect("sendfile at the end", os.sendfile(here.fileno(), fd, len(whole), 10), 0)
    expect("sendfile beyond the end", os.sendfile(here.fileno(), fd, 1 << 40, 10), 0)
    here.setblocking(False)
    sent = 0
    while (n := code(os.sendfile, here.fileno(), fd, 0, 10000)) == "ok":
        sent += 1
    expect("sendfile into a full socket", (n, sent > 0), ("EAGAIN", True))
    wo = os.open(f"{d}/wo", os.O_CREAT | os.O_WRONLY)
    expect("sendfile from a write-only", code(os.sendfile, here.fileno(), wo, 0, 1), "EBADF")
    expect("sendfile into a file", code(os.sendfile, wo, fd, 0, 1), "EINVAL")
    os.close(wo)
    os.unlink(f"{d}/wo")
    there.close()
    here.close()
    os.ftruncate(fd, 5)
    dup = os.dup(fd)
    os.close(fd)
    expect("dup keeps it", os.pread(dup, 10, 0), b"Jello")
    os.close(dup)

    app = os.open(a, os.O_WRONLY | os.O_APPEND)
    other = os.open(a, os.O_WRONLY | os.O_APPEND)
    os.write(app, b"1")
    os.write(other, b"2")
    os.write(app, b"3")
    expect("append", read(a), b"new123")
    expect("read of a write-only", code(os.read, app, 1), "EBADF")
    os.close(app)
    os.close(other)
    ro = os.open(a, os.O_RDONLY)
    expect("write to a read-only", code(os.write, ro, b"x"), "EBADF")
    expect("truncate of a read-only", code(os.ftruncate, ro, 1), "EINVAL")
    os.close(ro)
    os.truncate(a, 2)
    expect("truncate by path", read(a), b"ne")
    os.utime(a, (1, 1234567890))
    expect("utime", int(os.stat(a).st_mtime), 1234567890)

    # Каталоги: перенос с содержимым, список больше одного ответа ядра.
    os.makedirs(f"{d}/one/two")
    write(f"{d}/one/two/f", b"deep")
    expect("into itself", code(os.rename, f"{d}/one", f"{d}/one/two/x"), "EINVAL")
    os.rename(f"{d}/one", f"{d}/moved")
    expect("moved tree", read(f"{d}/moved/two/f"), b"deep")
    dirfd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
    os.fsync(dirfd)
    os.close(dirfd)
    names = {f"file-with-a-long-name-{i:04}" for i in range(700)}
    os.mkdir(f"{d}/many")
    for n in names:
        write(f"{d}/many/{n}", n.encode())
    expect("long list", set(os.listdir(f"{d}/many")), names)
    for n in names:
        expect("small file", read(f"{d}/many/{n}"), n.encode())
        os.unlink(f"{d}/many/{n}")
    expect("empty list", os.listdir(f"{d}/many"), [])
    expect("db in the root", "db" in os.listdir("/"), True)
    expect("no shared map", code(mmap_shared, a), "ENODEV")
    for path in (f"{d}/moved/two/f", a):
        os.unlink(path)
    for path in (f"{d}/moved/two", f"{d}/moved", f"{d}/many", d):
        os.rmdir(path)
    return "ok"


def mmap_shared(path):
    import mmap
    with open(path, "r+b") as f:
        mmap.mmap(f.fileno(), 1)


def model(q):
    """Случайные вызовы над одним файлом против массива в памяти; потоки —
    каждый со своим файлом."""
    seed, steps, threads = int(q.get("seed", 1)), int(q.get("n", 3000)), int(q.get("threads", 4))
    failed = []

    def run(k):
        rnd = random.Random(seed * 1000 + k)
        path = f"{ROOT}/model-{k}"
        want = bytearray()
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_TRUNC)
        try:
            for step in range(steps):
                what = rnd.random()
                at = rnd.randrange(0, len(want) + 20000)
                if rnd.random() < 0.5:
                    at = at // PAGE * PAGE
                n = rnd.choice((1, 100, 512, PAGE, PAGE, 2 * PAGE, 16384, 70000))
                if what < 0.5:
                    data = rnd.randbytes(n)
                    expect("pwrite", os.pwrite(fd, data, at), n)
                    if at > len(want):
                        want.extend(bytes(at - len(want)))
                    want[at:at + n] = data
                elif what < 0.9:
                    got = os.pread(fd, n, at)
                    if got != want[at:at + n]:
                        bad = next((i for i, (a, b) in enumerate(zip(got, want[at:at + n])) if a != b), -1)
                        raise AssertionError(
                            f"seed {seed}/{k} step {step}: read {n} at {at} of {len(want)}: "
                            f"{len(got)} bytes, differ from {bad}")
                elif what < 0.95:
                    n = rnd.randrange(0, len(want) + 30000)
                    os.ftruncate(fd, n)
                    if n < len(want):
                        del want[n:]
                    else:
                        want.extend(bytes(n - len(want)))
                elif what < 0.98:
                    os.fsync(fd)
                else:
                    os.close(fd)
                    if rnd.random() < 0.5:
                        os.rename(path, path + "x")
                        os.rename(path + "x", path)
                    fd = os.open(path, os.O_RDWR)
                if len(want) > 4 << 20:
                    os.ftruncate(fd, 0)
                    want = bytearray()
            expect("length", os.fstat(fd).st_size, len(want))
            expect("all", os.pread(fd, len(want) + 1, 0) == want, True)
        except Exception as e:
            failed.append(f"{e!r} {traceback.format_exc()[-300:]}")
        finally:
            os.close(fd)
            os.unlink(path)

    all_ = [threading.Thread(target=run, args=(k,)) for k in range(threads)]
    for t in all_:
        t.start()
    for t in all_:
        t.join()
    return "ok" if not failed else "\n".join(failed)


def trimmed(q):
    """Запись, отрезанная до фиксации, не остаётся на счету программы."""
    path = f"{ROOT}/trimmed"
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_TRUNC)
    for _ in range(int(q["mib"])):
        os.pwrite(fd, b"t" * (1 << 20), 0)
        os.ftruncate(fd, 0)
        os.fsync(fd)
    os.close(fd)
    os.unlink(path)
    return "ok"


def page(n, version):
    """Страница, по которой видно её место и версию."""
    head = b"%016d%016d" % (n, version)
    return head + hashlib.sha256(head).digest() * 126 + b"." * (PAGE - 32 - 32 * 126)


def big(q):
    """Файл больше памяти: пишется подряд, правится вразброс, читается."""
    path = f"{ROOT}/big"
    op, count = q["op"], int(q["mib"]) * 256
    start = time.monotonic()
    if op == "fill":
        with open(path, "wb", buffering=0) as f:
            for n in range(0, count, 256):
                f.write(b"".join(page(i, 0) for i in range(n, n + 256)))
            os.fsync(f.fileno())
    elif op == "update":
        rnd = random.Random(int(q["seed"]))
        fd = os.open(path, os.O_RDWR)
        for k in range(int(q["n"])):
            n = rnd.randrange(count)
            old = os.pread(fd, PAGE, n * PAGE)
            version = int(old[16:32])
            if old != page(n, version):
                return f"page {n} is damaged"
            os.pwrite(fd, page(n, version + 1), n * PAGE)
            if k % 500 == 499:
                os.fsync(fd)
        os.fsync(fd)
        os.close(fd)
    elif op == "check":
        total = 0
        with open(path, "rb", buffering=0) as f:
            for n in range(0, count, 64):
                data = f.read(64 * PAGE)
                for k in range(64):
                    p = data[k * PAGE:(k + 1) * PAGE]
                    version = int(p[16:32] or b"-1")
                    if p != page(n + k, version):
                        return f"page {n + k} is damaged"
                    total += version
        return f"ok {total} {time.monotonic() - start:.1f}"
    return f"ok {time.monotonic() - start:.1f}"


def io(_):
    """Счётчики `/proc/self/io`."""
    with open("/proc/self/io") as f:
        return f.read()


def eat(q):
    """Занимает память страницами и держит, пока не попросят другое число."""
    eaten.clear()
    for _ in range(int(q["mib"])):
        eaten.append(b"\1" * (1 << 20))
    return f"ok {len(eaten)}"


eaten = []


def torn(q):
    """Записи по 16 КиБ на месте без fsync: сбой не рвёт их пополам."""
    path, size, count = f"{ROOT}/torn", 4 * PAGE, 2000
    if q["op"] == "check":
        seen = set()
        with open(path, "rb") as f:
            for n in range(count):
                data = f.read(size)
                parts = {data[k:k + 16] for k in range(0, size, 16)}
                if len(parts) != 1:
                    return f"record {n} is torn: {sorted(parts)[:4]}"
                seen |= parts
        return f"ok {len(seen)}"
    fd = os.open(path, os.O_RDWR | os.O_CREAT)
    if os.fstat(fd).st_size < size * count:
        os.pwrite(fd, b"%016d" % 0 * (size * count // 16), 0)
        os.fsync(fd)
    rnd = random.Random()
    until = time.monotonic() + float(q["s"])
    version = time.monotonic_ns()
    while time.monotonic() < until:
        version += 1
        os.pwrite(fd, b"%016d" % version * (size // 16), rnd.randrange(count) * size)
    os.close(fd)
    return "ok"


def lost(q):
    """Одна фиксация: много страниц одного файла и усечение другого не по
    границе страницы. Ждёт, пока сохранится и то и другое."""
    grown, cut = f"{ROOT}/grown", f"{ROOT}/cut"
    size, rest = 3 << 20, PAGE + 1000
    if q["op"] == "check":
        with open(grown, "rb") as f:
            if f.read() != b"".join(page(n, 7) for n in range(size // PAGE)):
                return "grown is damaged"
        with open(cut, "rb") as f:
            return "ok" if f.read() == b"c" * rest else "cut is damaged"
    a = os.open(grown, os.O_RDWR | os.O_CREAT)
    b = os.open(cut, os.O_RDWR | os.O_CREAT)
    try:
        if q["op"] == "init":
            os.pwrite(b, b"c" * (16 * PAGE), 0)
            os.sync()
            os.fsync(b)
            return "ok"
        data = b"".join(page(n, 7) for n in range(size // PAGE))
        os.ftruncate(b, rest)
        os.pwrite(a, data, 0)
        os.sync()
        for fd in (a, b):
            for left in reversed(range(20)):
                try:
                    os.fsync(fd)
                    break
                except OSError:
                    if not left:
                        raise
        return "ok"
    finally:
        os.close(a)
        os.close(b)


def connect(name="shop"):
    db = sqlite3.connect(f"{ROOT}/{name}.sqlite", timeout=60, isolation_level=None)
    db.execute("PRAGMA synchronous=FULL")
    return db


def lite(q):
    op = q["op"]
    db = connect()
    try:
        if op == "init":
            mode = db.execute("PRAGMA journal_mode=WAL").fetchone()[0]
            db.execute("CREATE TABLE account (id INTEGER PRIMARY KEY, rest INTEGER, note TEXT)")
            db.execute("CREATE TABLE log (id INTEGER PRIMARY KEY, a INTEGER, b INTEGER, n INTEGER)")
            db.execute("BEGIN")
            db.executemany("INSERT INTO account VALUES (?, 1000, ?)", ((i, "x" * 200) for i in range(int(q["n"]))))
            db.execute("COMMIT")
            return f"ok {mode}"
        if op == "move":
            # Переводы в несколько потоков; ответ — последняя запись журнала.
            def work(k):
                own = connect()
                rnd = random.Random(k + time.monotonic_ns())
                count = own.execute("SELECT count(*) FROM account").fetchone()[0]
                for _ in range(int(q["n"])):
                    a, b, n = rnd.randrange(count), rnd.randrange(count), rnd.randrange(50)
                    own.execute("BEGIN IMMEDIATE")
                    own.execute("UPDATE account SET rest = rest - ? WHERE id = ?", (n, a))
                    own.execute("UPDATE account SET rest = rest + ? WHERE id = ?", (n, b))
                    own.execute("INSERT INTO log (a, b, n) VALUES (?, ?, ?)", (a, b, n))
                    own.execute("COMMIT")
                own.close()
            failed = []

            def guard(k):
                try:
                    work(k)
                except Exception as e:
                    failed.append(repr(e))
            ts = [threading.Thread(target=guard, args=(k,)) for k in range(int(q.get("threads", 1)))]
            start = time.monotonic()
            for t in ts:
                t.start()
            for t in ts:
                t.join()
            if failed:
                return "\n".join(failed)
            last = db.execute("SELECT max(id) FROM log").fetchone()[0]
            return f"ok {last} {time.monotonic() - start:.1f}"
        if op == "sum":
            good = db.execute("PRAGMA integrity_check").fetchone()[0]
            total, count = db.execute("SELECT sum(rest), count(*) FROM account").fetchone()
            last, rows = db.execute("SELECT coalesce(max(id), 0), count(*) FROM log").fetchone()
            return f"{good} {total - count * 1000} {last} {rows}"
        if op == "vacuum":
            db.execute("VACUUM")
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            return "ok"
    finally:
        db.close()
    return "?"


def rollback(_):
    """Журнал отката вместо WAL: создаётся и удаляется в каждой транзакции."""
    db = connect("old")
    mode = db.execute("PRAGMA journal_mode=DELETE").fetchone()[0]
    db.execute("CREATE TABLE IF NOT EXISTS t (a)")
    for i in range(50):
        db.execute("INSERT INTO t VALUES (?)", ("y" * 3000,))
    db.execute("BEGIN")
    db.execute("DELETE FROM t")
    db.execute("ROLLBACK")
    n = db.execute("SELECT count(*) FROM t").fetchone()[0]
    db.close()
    for name in os.listdir(ROOT):
        if name.startswith("old"):
            os.unlink(f"{ROOT}/{name}")
    return f"{mode} {n}"


def fill(q):
    """Занимает место до отказа, освобождает и занимает снова."""
    out = []
    for _ in range(int(q.get("rounds", 2))):
        fd = os.open(f"{ROOT}/fill", os.O_WRONLY | os.O_CREAT)
        done, why = 0, ""
        chunk = b"z" * (1 << 20)
        while not why:
            try:
                done += os.write(fd, chunk)
            except OSError as e:
                why = errno.errorcode[e.errno]
        # В полном хранилище прежнее переписывается.
        for at in range(0, done, done // 50 // PAGE * PAGE + PAGE):
            os.pwrite(fd, b"w" * PAGE, at)
        os.fsync(fd)
        os.close(fd)
        os.unlink(f"{ROOT}/fill")
        out.append(f"{done >> 20} {why}")
    return ", ".join(out)


def unlinked(_):
    """Место удалённого файла занято, пока он открыт."""
    chunk = b"z" * (1 << 20)

    def room(name):
        fd, done = os.open(f"{ROOT}/{name}", os.O_WRONLY | os.O_CREAT), 0
        os.unlink(f"{ROOT}/{name}")
        while True:
            try:
                done += os.write(fd, chunk)
            except OSError as e:
                expect("предел области", errno.errorcode[e.errno], "ENOSPC")
                return fd, done >> 20
    first, whole = room("held-1")
    second, more = room("held-2")
    os.close(first)
    os.close(second)
    third, again = room("held-3")
    os.close(third)
    return f"{whole} {more} {again}"


def keep(q):
    """Файл, который должен пережить чужую загрузку: op=write или read."""
    if q["op"] == "write":
        write(f"{ROOT}/keep", b"mine")
        return "ok"
    return read(f"{ROOT}/keep").decode()


def ls(_):
    return "\n".join(f"{e.name} {e.stat().st_size}" for e in sorted(os.scandir(ROOT), key=lambda e: e.name))


def shared(q):
    """Файлы для reader.py: положить (op=make) или проверить и убрать."""
    d = f"{ROOT}/shared"
    if q["op"] == "make":
        os.mkdir(d)
        write(f"{d}/a", b"hello")
        db = sqlite3.connect(f"{d}/ten.db")
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("CREATE TABLE t (a)")
        db.executemany("INSERT INTO t VALUES (?)", [(i,) for i in range(10)])
        db.commit()
        db.close()
        return "ok"
    expect("files", sorted(os.listdir(d)), ["a", "ten.db"])
    expect("content", read(f"{d}/a"), b"hello")
    # Блокировка владельца не ждёт читателя.
    with open(f"{d}/a", "r+b") as f:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.lockf(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    for name in os.listdir(d):
        os.unlink(f"{d}/{name}")
    os.rmdir(d)
    return "ok"


ROUTES = {"/eat": eat, "/io": io, "/shared": shared, "/rules": rules, "/model": model, "/trimmed": trimmed, "/big": big, "/torn": torn, "/lost": lost, "/sqlite": lite,
          "/rollback": rollback, "/fill": fill, "/unlinked": unlinked, "/keep": keep, "/ls": ls, "/ready": lambda _: "ok"}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        url = urlsplit(self.path)
        try:
            text = ROUTES[url.path]({k: v[0] for k, v in parse_qs(url.query).items()})
            status = 200
        except Exception as e:
            text, status = f"{e!r}\n{traceback.format_exc()[-1200:]}", 500
        body = text.encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    # Файл выпуска общий, а блокировка на нём — своя у каждой программы:
    # app и other берут её обе (tools/test-db.sh), второй раз — уже нет.
    # У none нет ни /db, ни права на блокировки.
    if os.path.isdir("/db"):
        mine, again = open(__file__), open(__file__)
        lock = [code(fcntl.flock, f, fcntl.LOCK_EX | fcntl.LOCK_NB) for f in (mine, again)]
        print("release file lock:", *lock, flush=True)
    print("db app listening", json.dumps(sys.version), flush=True)
    ThreadingHTTPServer(("0.0.0.0", int(os.environ["PORT"])), Handler).serve_forever()
