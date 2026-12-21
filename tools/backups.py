#!/usr/bin/env python3
"""Копии тома /data или хранилища /db с историей — на приёмнике, а не на машине WS-OS.

Приёмник сам забирает выгрузку (`ssh HOST volume export`) ключом
`role=backup`: у машины нет ни адреса, ни ключа приёмника, поэтому прежние
копии она не удалит и не перезапишет, даже захваченная целиком.

  backups.py pull HOST DIR     забрать копию, проверить, убрать лишние по ступеням
                               (--store db — хранилище /db, в свой каталог DIR)
  backups.py check DIR         код 1, если свежей проверенной копии нет
  backups.py verify DIR [COPY] проверить заново (контрольная сумма, базы)
  backups.py list DIR [--area NAME]   копии; с --area — файлы и строки таблиц
  backups.py diff DIR OLD NEW [--area NAME]   что изменилось между копиями

Копия — ГГГГММДДTЧЧММССZ.tar и описание .json рядом. Содержимому архива
доверия нет: его могла писать захваченная программа. Имена из архива путями
на диске не становятся, ссылки не раскрываются.

Нужен Python 3.8+, Linux или WSL.
"""

import argparse
import contextlib
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time

NAME = re.compile(r"\d{8}T\d{6}Z")
STAMP = "%Y%m%dT%H%M%SZ"
SQLITE = b"SQLite format 3\0"
# Без журнала копия базы, снятая посреди записи, неполна.
JOURNALS = ("-wal", "-journal")
CHUNK = 1 << 20
# Непригодные копии хранятся для разбора, но пригодных не вытесняют.
KEEP_BAD = 3
TABLES = 200


class Failure(Exception):
    pass


def clean(text, limit=300):
    """Строка с машины — без управляющих символов терминала."""
    return "".join(c if c.isprintable() else "?" for c in str(text))[:limit]


def area_of(path, store):
    parts = path.split("/")
    if parts[0] == ".apps":
        return parts[1] if len(parts) > 1 else ""
    # В копии /db области — в корне архива.
    return parts[0] if store == "db" and len(parts) > 1 else ""


def quoted(name):
    return '"' + name.replace('"', '""') + '"'


def check_database(path, seconds):
    """(ошибка или None, {таблица: строк}) базы SQLite с её журналом."""
    deadline = time.monotonic() + seconds
    try:
        with contextlib.closing(sqlite3.connect(str(path))) as db:
            db.set_progress_handler(lambda: time.monotonic() > deadline, 10000)
            # Схему писала программа: её функции и представления не в доверии.
            db.execute("PRAGMA trusted_schema = OFF")
            db.execute("PRAGMA cell_size_check = ON")
            verdict = db.execute("PRAGMA integrity_check(1)").fetchone()[0]
            if verdict != "ok":
                return clean(verdict), {}
            rows = {}
            names = db.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
                " AND sql NOT LIKE 'CREATE VIRTUAL%' ORDER BY name LIMIT ?",
                (TABLES,),
            ).fetchall()
            for (name,) in names:
                count = db.execute(f"SELECT count(*) FROM {quoted(name)}").fetchone()
                rows[clean(name, 100)] = count[0]
            return None, rows
    except (sqlite3.Error, UnicodeError) as e:
        return clean(e), {}


def inspect(archive, scratch, db_seconds):
    """Разбирает архив целиком: файлы с суммами, базы — с проверкой."""
    size = archive.stat().st_size
    with archive.open("rb") as f:
        f.seek(max(0, size - 1024))
        if size < 1024 or f.read() != bytes(1024):
            raise Failure("архив оборван: нет конца")
    files, databases, journals = {}, {}, {}
    with tempfile.TemporaryDirectory(dir=scratch, prefix=".check-") as tmp:
        tmp = Path(tmp)
        try:
            with tarfile.open(archive, "r:") as tar:
                for n, entry in enumerate(tar):
                    path = entry.name[2:] if entry.name.startswith("./") else entry.name
                    if path in files:
                        raise Failure(f"имя в архиве дважды: {clean(path)}")
                    if entry.issym() or entry.islnk():
                        files[path] = {"link": entry.linkname}
                        continue
                    if not entry.isfile():
                        continue
                    data = tar.extractfile(entry)
                    digest = hashlib.sha256()
                    head = data.read(CHUNK)
                    keep = head.startswith(SQLITE) or path.endswith(JOURNALS)
                    out = (tmp / f"{n}.part").open("wb") if keep else None
                    total, block = 0, head
                    while block:
                        digest.update(block)
                        total += len(block)
                        if out:
                            out.write(block)
                        block = data.read(CHUNK)
                    if out:
                        out.close()
                        (databases if head.startswith(SQLITE) else journals)[path] = out.name
                    if total != entry.size:
                        raise Failure(f"файл короче заявленного: {clean(path)}")
                    files[path] = {"size": total, "sha256": digest.hexdigest()}
        except (tarfile.TarError, OSError, ValueError) as e:
            raise Failure(f"архив не читается: {clean(e)}") from e
        bad = []
        for n, (path, stored) in enumerate(sorted(databases.items())):
            # Имя базы и её журнала на диске — наши, не из архива.
            place = tmp / f"db{n}"
            os.rename(stored, place)
            for end in JOURNALS:
                if path + end in journals:
                    os.rename(journals[path + end], f"{place}{end}")
            error, rows = check_database(place, db_seconds)
            files[path]["rows"] = rows
            if error:
                files[path]["error"] = error
                bad.append(f"{clean(path)}: {error}")
    return files, len(databases), bad


def digest_of(path):
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(CHUNK), b""):
            digest.update(block)
    return digest.hexdigest()


def write_json(path, value):
    part = path.with_suffix(".json.part")
    with part.open("w", encoding="utf-8") as f:
        json.dump(value, f, ensure_ascii=True, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())
    os.replace(part, path)


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def copies(root):
    """[(имя, время, описание)] от старых к новым; без описания — непригодна."""
    found = []
    for path in sorted(root.glob("*.tar")):
        if not NAME.fullmatch(path.stem):
            continue
        try:
            at = datetime.datetime.strptime(path.stem, STAMP)
            at = at.replace(tzinfo=datetime.timezone.utc)
        except ValueError:
            continue
        try:
            about = json.loads(path.with_suffix(".json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            about = {"ok": False, "why": ["нет описания: проверка не завершена"]}
        found.append((path.stem, at, about))
    return found


def kept(times, last, days, weeks, months):
    """Что оставить: `last` последних и последнюю копию каждого из последних N дней, недель и
    месяцев, в которых копии есть. Счёт — по копиям, а не по календарю:
    пока выгрузка стоит, старые копии не стареют до удаления."""
    keep = set(sorted(times)[-last:])
    for count, period in (
        (days, lambda t: t.date()),
        (weeks, lambda t: t.isocalendar()[:2]),
        (months, lambda t: (t.year, t.month)),
    ):
        seen = []
        for t in sorted(times, reverse=True):
            if period(t) not in seen:
                if len(seen) == count:
                    break
                seen.append(period(t))
                keep.add(t)
    return keep


def prune(root, args):
    found = copies(root)
    good = [at for _, at, about in found if about.get("ok")]
    keep = kept(good, args.last, args.days, args.weeks, args.months)
    bad = [at for _, at, about in found if not about.get("ok")]
    keep |= set(bad[-KEEP_BAD:])
    for name, at, _ in found:
        if at not in keep:
            (root / f"{name}.tar").unlink()
            with contextlib.suppress(FileNotFoundError):
                (root / f"{name}.json").unlink()
            print(f"удалена по сроку: {name}")


def ssh_command(args):
    command = shlex.split(args.ssh) + ["-p", str(args.port), "-T"]
    command += ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes"]
    command += ["-o", "ConnectTimeout=20", "-o", "ServerAliveInterval=15"]
    if args.known_hosts:
        command += ["-o", f"UserKnownHostsFile={args.known_hosts}"]
    if args.key:
        command += ["-o", "IdentitiesOnly=yes", "-i", args.key]
    return command + ["--", args.host, "db" if args.store == "db" else "volume", "export"]


def fetch(args, part):
    """Выгрузка в `part`: не больше предела и не в последнее место диска."""
    limit = int(args.max_gib * (1 << 30))
    reserve = int(args.reserve_gib * (1 << 30))
    total = 0
    process = subprocess.Popen(
        ssh_command(args), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE
    )
    try:
        with part.open("xb") as out:
            while True:
                block = process.stdout.read(CHUNK)
                if not block:
                    break
                total += len(block)
                if total > limit:
                    raise Failure(f"выгрузка больше {args.max_gib} ГиБ (--max-gib)")
                if shutil.disk_usage(part.parent).free < reserve:
                    raise Failure("на приёмнике кончается место")
                out.write(block)
            out.flush()
            os.fsync(out.fileno())
        code = process.wait()
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        process.stdout.close()
    if code != 0:
        with part.open("rb") as f:
            said = f.read(300).decode("utf-8", "replace") if total < 4096 else ""
        raise Failure(f"выгрузка не удалась (ssh: код {code}): {clean(said.strip())}")


def describe(archive, root, args):
    about = {"size": archive.stat().st_size, "sha256": digest_of(archive)}
    try:
        files, databases, bad = inspect(archive, root, args.db_seconds)
        about.update(ok=not bad, why=bad, files=files, databases=databases)
    except Failure as e:
        about.update(ok=False, why=[str(e)], files={}, databases=0)
    about["verified"] = int(time.time())
    return about


def report(name, about):
    count = len(about.get("files", {}))
    if about["ok"]:
        print(f"{name}: годна, файлов {count}, баз проверено {about['databases']}")
        return 0
    print(f"{name}: НЕ ГОДНА: {'; '.join(about['why'])}", file=sys.stderr)
    return 1


@contextlib.contextmanager
def locked(root):
    with (root / ".lock").open("w") as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise Failure("другой запуск ещё работает с этим каталогом") from None
        yield


def pull(args):
    root = args.dir
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    with locked(root):
        for rest in root.glob(".pull-*"):
            rest.unlink()
        name = datetime.datetime.now(datetime.timezone.utc).strftime(STAMP)
        final = root / f"{name}.tar"
        if final.exists():
            raise Failure(f"копия {name} уже есть")
        part = root / f".pull-{name}"
        try:
            fetch(args, part)
            about = describe(part, root, args)
            about["store"] = args.store
            os.chmod(part, 0o400)
            os.rename(part, final)
        finally:
            with contextlib.suppress(FileNotFoundError):
                part.unlink()
        write_json(root / f"{name}.json", about)
        sync_dir(root)
        code = report(name, about)
        # Негодная копия прежних не вытесняет.
        if code == 0:
            prune(root, args)
        return code


def check(args):
    good = [(name, at) for name, at, about in copies(args.dir) if about.get("ok")]
    if not good:
        raise Failure("годных копий нет")
    name, at = good[-1]
    age = (datetime.datetime.now(datetime.timezone.utc) - at).total_seconds() / 3600
    if age > args.max_age_hours:
        raise Failure(f"последняя годная копия {name}: {age:.1f} ч назад, предел {args.max_age_hours} ч")
    print(f"последняя годная копия {name}: {age:.1f} ч назад, всего годных {len(good)}")
    return 0


def one(root, name):
    for found, _, about in copies(root):
        if found == name:
            return about
    raise Failure(f"нет копии {clean(name)}")


def verify(args):
    with locked(args.dir):
        names = [args.copy] if args.copy else [name for name, _, _ in copies(args.dir)]
        code = 0
        for name in names:
            before = one(args.dir, name)
            about = describe(args.dir / f"{name}.tar", args.dir, args)
            about["store"] = before.get("store", "data")
            if "sha256" in before and before["sha256"] != about["sha256"]:
                # Описание не переписываем: по нему видно подмену.
                print(f"{name}: НЕ ГОДНА: файл изменился после выгрузки", file=sys.stderr)
                code = 1
                continue
            write_json(args.dir / f"{name}.json", about)
            code |= report(name, about)
        return code


def list_copies(args):
    for name, _, about in copies(args.dir):
        print(f"{name}  {'годна' if about.get('ok') else 'НЕ ГОДНА'}  {about.get('size', 0) // 1024} КиБ")
        if args.area is None:
            continue
        for path, f in sorted(about.get("files", {}).items()):
            if area_of(path, about.get("store")) != args.area or "size" not in f:
                continue
            rows = " ".join(f"{t}={n}" for t, n in f.get("rows", {}).items())
            print(f"    {clean(path)}  {f['size']}  {f['sha256'][:12]}  {rows}".rstrip())
    return 0


def diff(args):
    old = one(args.dir, args.old)
    store, old = old.get("store"), old.get("files", {})
    new = one(args.dir, args.new).get("files", {})
    for path in sorted(set(old) | set(new)):
        if args.area is not None and area_of(path, store) != args.area:
            continue
        a, b = old.get(path), new.get(path)
        if a == b:
            continue
        what = "нет в новой" if b is None else "новый" if a is None else "изменён"
        tables = []
        rows_a, rows_b = (a or {}).get("rows", {}), (b or {}).get("rows", {})
        for t in sorted(set(rows_a) | set(rows_b)):
            if rows_a.get(t) != rows_b.get(t):
                tables.append(f"{t}: {rows_a.get(t, '-')} → {rows_b.get(t, '-')}")
        print(f"{what:12} {clean(path)}  {', '.join(tables)}".rstrip())
    return 0


def positive(text):
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("не меньше 1")
    return value


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("pull")
    p.add_argument("host")
    p.add_argument("dir", type=Path)
    p.add_argument("--store", choices=("data", "db"), default="data")
    p.add_argument("--last", type=positive, default=7)
    p.add_argument("--days", type=positive, default=14)
    p.add_argument("--weeks", type=positive, default=8)
    p.add_argument("--months", type=positive, default=12)
    p.add_argument("--port", type=int, default=int(os.environ.get("WSOS_SSH_PORT") or 22))
    p.add_argument("--key", default=os.environ.get("WSOS_SSH_KEY"))
    p.add_argument("--known-hosts", default=os.environ.get("WSOS_KNOWN_HOSTS"))
    p.add_argument("--max-gib", type=float, default=64)
    p.add_argument("--reserve-gib", type=float, default=1)
    p.add_argument("--ssh", default="ssh", help="команда вместо ssh")
    p.set_defaults(run=pull)
    c = sub.add_parser("check")
    c.add_argument("dir", type=Path)
    c.add_argument("--max-age-hours", type=float, default=26)
    c.set_defaults(run=check)
    v = sub.add_parser("verify")
    v.add_argument("dir", type=Path)
    v.add_argument("copy", nargs="?")
    v.set_defaults(run=verify)
    for q in (p, v):
        q.add_argument("--db-seconds", type=float, default=600)
    ls = sub.add_parser("list")
    ls.add_argument("dir", type=Path)
    ls.add_argument("--area")
    ls.set_defaults(run=list_copies)
    d = sub.add_parser("diff")
    d.add_argument("dir", type=Path)
    d.add_argument("old")
    d.add_argument("new")
    d.add_argument("--area")
    d.set_defaults(run=diff)
    args = parser.parse_args()
    if args.command == "pull" and args.host.startswith("-"):
        parser.error("host")
    os.umask(0o077)
    try:
        if args.command != "pull" and not args.dir.is_dir():
            raise Failure(f"нет каталога {args.dir}")
        return args.run(args)
    except (Failure, OSError) as e:
        print(f"backups: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
