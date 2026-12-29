#!/usr/bin/env python3
"""Копии хранилища /files с историей — на приёмнике, а не на машине WS-OS.

Файлы в /files неизменяемы, поэтому копия — это список имён, а содержимое
хранится один раз: приёмник сверяет список и забирает только новые файлы.
Ключ — тот же `role=backup`, что у wsos backups.

  files-backup.py pull HOST DIR        забрать новое, записать список, убрать лишнее
  files-backup.py list DIR [COPY]      копии; с COPY — имена и длины
  files-backup.py tar DIR [COPY] [--prefix PATH]   архив копии на stdout, без COPY —
                                       последней полной: ... tar DIR | ssh HOST files import

DIR/objects/КЛЮЧ — содержимое (номер, хеш и длина файла), DIR/ГГГГММДДTЧЧММССZ.list
— имена. Файлов, повреждённых на диске машины, в копии нет: такая копия помечена
неполной, и последнюю полную она не вытесняет. Именам с машины доверия нет: на
диске приёмника путями они не становятся. Нужен Python 3.8+, Linux или WSL.
"""

import argparse
import contextlib
import datetime
import errno
import fcntl
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse

NAME = re.compile(r"\d{8}T\d{6}Z")
KEY = re.compile(r"([0-9a-f]{1,16})-[0-9a-f]{1,16}-([0-9a-f]{1,16})")
STAMP = "%Y%m%dT%H%M%SZ"
CHUNK = 1 << 20
# Файлы меняются, пока идёт копия: список и содержимое сходятся не сразу.
ROUNDS = 5


class Failure(Exception):
    pass


def clean(text, limit=300):
    """Строка с машины — без управляющих символов терминала."""
    return "".join(c if c.isprintable() else "?" for c in str(text))[:limit]


def command(args, words):
    out = shlex.split(args.ssh) + ["-p", str(args.port), "-T"]
    out += ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes"]
    out += ["-o", "ConnectTimeout=20", "-o", "ServerAliveInterval=15"]
    if args.key:
        out += ["-o", "IdentitiesOnly=yes", "-i", args.key]
    if args.known_hosts:
        out += ["-o", f"UserKnownHostsFile={args.known_hosts}"]
    return out + ["--", args.host, words]


def parse(text):
    """[(ключ, длина, время, путь)] списка; оборванный — ошибка."""
    lines = text.splitlines()
    end = lines.pop().split() if lines else []
    if len(end) not in (2, 4) or end[0] != "end" or end[1] != str(len(lines)):
        raise Failure("список оборван")
    out = []
    for line in lines:
        parts = line.split(" ")
        if len(parts) != 4:
            raise Failure(f"непонятная строка списка: {clean(line)}")
        key, size, mtime, path = parts
        found = KEY.fullmatch(key)
        if key != "dir" and (not found or int(found[2], 16) != int(size)):
            raise Failure(f"непонятный ключ: {clean(key)}")
        out.append((key, int(size), int(mtime), path))
    return out


def listing(args):
    run = subprocess.run(command(args, "files list"), stdin=subprocess.DEVNULL, capture_output=True, timeout=args.seconds)
    if run.returncode:
        why = clean(run.stderr.decode("utf-8", "replace") or run.stdout.decode("utf-8", "replace"))
        raise Failure(f"files list: {why}")
    text = run.stdout.decode("utf-8")
    return text, parse(text)


def absent_in(text):
    """Сколько файлов сервера в этом списке нет: `end ЧИСЛО absent СКОЛЬКО`."""
    end = text.splitlines()[-1].split()
    return int(end[3]) if len(end) == 4 else 0


def have(objects, key):
    """Есть ли содержимое целиком: длина файла записана в ключе."""
    try:
        found = (objects / key).lstat()
    except FileNotFoundError:
        return False
    return stat.S_ISREG(found.st_mode) and found.st_size == int(KEY.fullmatch(key)[2], 16)


def missing(entries, objects):
    return {k: n for k, n, _, _ in entries if k != "dir" and not have(objects, k)}


def sync(directory):
    """Имена каталога — на диске: файл с потерянным именем не найти."""
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def reading(root, how):
    """Замок содержимого: сборка архива держит его общим, уборка — своим.

    Отдельный от `.lock`: архив собирается часами, и копии это не мешает."""
    try:
        lock = open(os.open(root / ".reading", os.O_RDONLY | os.O_CREAT, 0o644), "rb")
    except OSError as e:
        # Каталог только для чтения: уборки в нём нет.
        if how == fcntl.LOCK_SH and e.errno in (errno.EROFS, errno.EACCES):
            return contextlib.nullcontext()
        raise
    try:
        fcntl.flock(lock, how)
    except BaseException:
        lock.close()
        raise
    return lock


def lost(root):
    """Ключи файлов, повреждённых на диске сервера: их содержимого в копии нет.

    Убрать файл `damaged` — попробовать забрать их снова."""
    path = root / "damaged"
    return set(path.read_text(encoding="utf-8").split()) if path.is_file() else set()


def fetch(args, objects, wanted):
    """Забирает файлы с номерами от наименьшего недостающего.

    Возвращает ключи тех, что сервер прочёл не целиком (за ними в архиве идёт
    пустой `КЛЮЧ.damaged`): их содержимое не сохраняется. Поэтому файл получает
    своё имя, только когда видно, что идёт за ним."""
    damaged, ready = set(), None

    def keep():
        nonlocal ready
        if ready:
            os.replace(objects / ready[0], objects / ready[1])
        ready = None

    since = min(int(k.split("-")[0], 16) for k in wanted) - 1
    proc = subprocess.Popen(
        command(args, f"files export --by-key --since {since}"),
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
    got, limit = 0, int(args.max_gib * (1 << 30))
    try:
        with tarfile.open(fileobj=proc.stdout, mode="r|", bufsize=CHUNK) as tar:
            for entry in tar:
                key, _, mark = entry.name.partition(".")
                if entry.isreg() and mark == "damaged" and KEY.fullmatch(key):
                    damaged.add(key)
                    # Забранное целым в прошлый раз остаётся.
                    if ready and ready[1] == key:
                        (objects / ready[0]).unlink()
                        ready = None
                    continue
                keep()
                found = KEY.fullmatch(entry.name)
                if not entry.isreg() or not found or int(found[2], 16) != entry.size:
                    raise Failure(f"неожиданная запись архива: {clean(entry.name)}")
                got += entry.size
                if got > limit:
                    raise Failure("выгрузка больше --max-gib")
                if have(objects, entry.name):
                    continue
                source = tar.extractfile(entry)
                with tempfile.NamedTemporaryFile(dir=objects, prefix="part-", delete=False) as part:
                    try:
                        left = entry.size
                        while left:
                            data = source.read(min(CHUNK, left))
                            if not data:
                                raise Failure("архив оборван")
                            part.write(data)
                            left -= len(data)
                        part.flush()
                        os.fsync(part.fileno())
                        ready = Path(part.name).name, entry.name
                    except BaseException:
                        os.unlink(part.name)
                        raise
        # Архив, оборванный между файлами, от законченного не отличить; 255 —
        # оборвалась сама связь.
        code = proc.wait(timeout=60)
        if code and (not damaged or code == 255):
            raise Failure("files export не завершилась")
        keep()
        sync(objects)
    except (tarfile.TarError, EOFError) as e:
        raise Failure(f"архив: {clean(e)}") from e
    finally:
        proc.stdout.close()
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        if ready:
            (objects / ready[0]).unlink(missing_ok=True)
    return damaged


def copies(root):
    return sorted(p.stem for p in root.glob("*.list") if NAME.fullmatch(p.stem))


def text_of(root, name):
    if not NAME.fullmatch(name):
        raise Failure("копия — ГГГГММДДTЧЧММССZ")
    return (root / f"{name}.list").read_text(encoding="utf-8")


def read(root, name):
    return parse(text_of(root, name))


def last_whole(root):
    """Последняя копия, в которой есть все файлы сервера и их содержимое."""
    for name in reversed(copies(root)):
        text = text_of(root, name)
        if not absent_in(text) and not missing(parse(text), root / "objects"):
            return name
    return None


def prune(root, objects, days):
    """Убирает старые списки (последний и последний полный — никогда) и
    содержимое без списка."""
    names = copies(root)
    whole = last_whole(root)
    edge = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days)
    for name in names[:-1]:
        if name == whole:
            continue
        if datetime.datetime.strptime(name, STAMP).replace(tzinfo=datetime.timezone.utc) < edge:
            (root / f"{name}.list").unlink()
    used = {e[0] for name in copies(root) for e in read(root, name)}
    removed = 0
    for path in objects.iterdir():
        if path.name not in used:
            path.unlink()
            removed += 1
    return removed


def tidy(root, objects, days):
    """[`prune`], если сейчас из копий не собирают архив: он берёт содержимое
    по одному файлу. `None` — уборка отложена до следующего раза."""
    try:
        lock = reading(root, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return None
    with lock:
        return prune(root, objects, days)


def pull(args):
    objects = args.dir / "objects"
    objects.mkdir(parents=True, exist_ok=True)
    sync(args.dir)
    with open(args.dir / ".lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fetched, damaged = 0, lost(args.dir)
        for _ in range(ROUNDS):
            text, entries = listing(args)
            wanted = {k: n for k, n in missing(entries, objects).items() if k not in damaged}
            if not wanted:
                break
            damaged |= fetch(args, objects, wanted)
            fetched += sum(1 for k in wanted if have(objects, k))
        else:
            raise Failure("файлы меняются быстрее, чем копируются")
        # Без содержимого список не восстановить: таких файлов в нём нет, их
        # имена — на экране.
        absent = {k for k in damaged & {e[0] for e in entries} if not have(objects, k)}
        names = [clean(urllib.parse.unquote(e[3]), 4096) for e in entries if e[0] in absent]
        if absent:
            lines = [line for line in text.splitlines()[:-1] if line.split(" ")[0] not in absent]
            text = "\n".join([*lines, f"end {len(lines)} absent {len(absent)}"]) + "\n"
            entries = parse(text)
            (args.dir / "damaged").write_text("\n".join(sorted(absent)) + "\n", encoding="utf-8")
        else:
            (args.dir / "damaged").unlink(missing_ok=True)
        while True:
            name = time.strftime(STAMP, time.gmtime())
            path = args.dir / f"{name}.list"
            if not path.exists():
                break
            time.sleep(0.2)
        part = args.dir / f".{name}.part"
        with open(part, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(part, path)
        sync(args.dir)
        removed = tidy(args.dir, objects, args.days)
    files = [e for e in entries if e[0] != "dir"]
    size = sum(e[1] for e in files)
    print(f"{name}: {len(files)} файлов, {size >> 20} МиБ; новых {fetched}, "
          + ("старое не убрано: из копий собирают архив" if removed is None else f"убрано {removed}"))
    if names:
        raise Failure(f"повреждены на диске сервера, в копию не вошли ({len(names)}): " + ", ".join(names[:20]))


def chosen(args):
    if args.copy:
        return args.copy
    names = copies(args.dir)
    if not names:
        raise Failure("копий нет")
    whole = last_whole(args.dir)
    if not whole:
        raise Failure(f"полных копий нет; взять неполную — назвать её: {names[-1]}")
    if whole != names[-1]:
        print(f"files-backup: взята последняя полная копия {whole}; {names[-1]} новее, но в ней не все файлы", file=sys.stderr)
    return whole


def list_copies(args):
    if args.copy:
        for key, size, _, path in read(args.dir, args.copy):
            print(f"{'dir' if key == 'dir' else size:>12} {clean(urllib.parse.unquote(path), 4096)}")
        return
    for name in copies(args.dir):
        files = [e for e in read(args.dir, name) if e[0] != "dir"]
        absent = absent_in(text_of(args.dir, name))
        gone = len(missing(files, args.dir / "objects"))
        note = f"; НЕПОЛНАЯ: нет повреждённых на сервере ({absent})" if absent else ""
        note += f"; НЕПОЛНАЯ: нет содержимого файлов ({gone})" if gone else ""
        print(f"{name}: {len(files)} файлов, {sum(e[1] for e in files) >> 20} МиБ{note}")


def archive(args):
    with reading(args.dir, fcntl.LOCK_SH):
        write_archive(args)


def write_archive(args):
    entries = read(args.dir, chosen(args))
    gone = missing(entries, args.dir / "objects")
    if gone:
        raise Failure(f"в копии нет содержимого {len(gone)} файлов")
    with tarfile.open(fileobj=sys.stdout.buffer, mode="w|", format=tarfile.PAX_FORMAT) as tar:
        for key, size, mtime, quoted in entries:
            path = urllib.parse.unquote(quoted)
            inside = (path + "/").startswith(args.prefix.rstrip("/") + "/")
            # Каталоги выше `--prefix` нужны, чтобы было куда класть.
            above = key == "dir" and args.prefix.startswith(path + "/")
            if args.prefix and not (inside or above):
                continue
            info = tarfile.TarInfo(path)
            info.mtime = mtime
            if key == "dir":
                info.type, info.mode = tarfile.DIRTYPE, 0o755
                tar.addfile(info)
                continue
            info.size, info.mode = size, 0o644
            with open(args.dir / "objects" / key, "rb") as f:
                tar.addfile(info, f)


def main():
    p = argparse.ArgumentParser(description="Копии /files с историей")
    sub = p.add_subparsers(dest="what", required=True)
    q = sub.add_parser("pull")
    q.add_argument("host")
    q.add_argument("dir", type=Path)
    q.add_argument("--days", type=int, default=30, help="сколько дней хранить списки")
    q.add_argument("--port", type=int, default=int(os.environ.get("WSOS_SSH_PORT") or 22))
    q.add_argument("--key", default=os.environ.get("WSOS_SSH_KEY"))
    q.add_argument("--known-hosts", default=os.environ.get("WSOS_KNOWN_HOSTS"))
    q.add_argument("--max-gib", type=float, default=1024)
    q.add_argument("--seconds", type=float, default=600, help="срок на список")
    q.add_argument("--ssh", default="ssh", help="команда вместо ssh")
    q.set_defaults(run=pull)
    q = sub.add_parser("list")
    q.add_argument("dir", type=Path)
    q.add_argument("copy", nargs="?")
    q.set_defaults(run=list_copies)
    q = sub.add_parser("tar")
    q.add_argument("dir", type=Path)
    q.add_argument("copy", nargs="?")
    q.add_argument("--prefix", default="", help="только этот путь: app/uploads")
    q.set_defaults(run=archive)
    args = p.parse_args()
    try:
        args.run(args)
    except BlockingIOError:
        sys.exit("files-backup: другая копия ещё идёт")
    except (Failure, OSError, subprocess.SubprocessError) as e:
        sys.exit(f"files-backup: {clean(e)}")


main()
