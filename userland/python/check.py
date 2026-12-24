# Самопроверка CPython на WS-OS (tools/test-python.sh): каждая проверка
# печатает "ok <имя>" или "FAIL <имя>: <ошибка>", в конце — "python check done".
# Работает и на хосте (так снимается трасса для профиля python).
#   check.py [каталог для файлов]  — по умолчанию /tmp
import asyncio, errno, hashlib, json, os, sqlite3, sys, threading, time
import concurrent.futures

DIR = sys.argv[1] if len(sys.argv) > 1 else "/tmp"
failed = 0


def check(name):
    def wrap(fn):
        global failed
        t = time.monotonic()
        try:
            detail = fn()
            ms = (time.monotonic() - t) * 1000
            print(f"ok {name}{': ' + detail if detail else ''} ({ms:.0f} ms)", flush=True)
        except Exception as e:  # noqa: BLE001 — отчёт о любой ошибке
            failed += 1
            print(f"FAIL {name}: {type(e).__name__}: {e}", flush=True)
        return fn
    return wrap


@check("threads")
def _():
    with concurrent.futures.ThreadPoolExecutor(4) as ex:
        digests = list(ex.map(lambda i: hashlib.sha256(bytes([i]) * 1_000_000).hexdigest(), range(8)))
    assert len(set(digests)) == 8
    return f"{threading.active_count()} threads alive after pool"


@check("sqlite3")
def _():
    path = os.path.join(DIR, "check.db")
    for suffix in ("", "-wal", "-shm"):
        if os.path.exists(path + suffix):
            os.unlink(path + suffix)
    db = sqlite3.connect(path)
    db.execute("pragma journal_mode=wal")
    db.execute("create table t(x integer, s text)")
    db.executemany("insert into t values(?, ?)", [(i, str(i)) for i in range(5000)])
    db.commit()

    # Второе соединение из другого потока: блокировки fcntl между соединениями.
    def reader():
        r = sqlite3.connect(path)
        return r.execute("select count(*), sum(x) from t").fetchone()
    with concurrent.futures.ThreadPoolExecutor(2) as ex:
        rows = list(ex.map(lambda _: reader(), range(2)))
    assert rows == [(5000, sum(range(5000)))] * 2, rows
    assert db.execute("pragma integrity_check").fetchone()[0] == "ok"
    db.close()
    return "wal, 2 readers"


@check("copy")
def _():
    # copy2 и copytree спрашивают расширенные свойства (listxattr).
    import shutil
    top = os.path.join(DIR, "copy")
    shutil.rmtree(top, ignore_errors=True)
    os.makedirs(top + "/a")
    with open(top + "/a/f", "w") as f:
        f.write("text")
    os.symlink("f", top + "/a/link")
    os.utime(top + "/a/f", (1e9, 1e9))
    shutil.copy2(top + "/a/f", top + "/g")
    shutil.copytree(top + "/a", top + "/b", symlinks=True)
    assert os.stat(top + "/g").st_mtime == os.stat(top + "/b/f").st_mtime == 1e9
    assert os.readlink(top + "/b/link") == "f"
    assert os.listxattr(top + "/g") == []
    try:
        os.listxattr(top + "/absent")
    except FileNotFoundError:
        return "copy2, copytree, no attributes"
    raise AssertionError("listxattr of a missing file")


async def stream_roundtrip():
    # Потоки asyncio по паре socketpair (слушать порт заданию манифест не
    # даёт; HTTP поверх цикла проверяют серверы uvicorn теста), сон и пул
    # потоков (asyncio.to_thread).
    import socket
    a, b = socket.socketpair()
    ra, wa = await asyncio.open_connection(sock=a)
    rb, wb = await asyncio.open_connection(sock=b)
    for i in range(3):
        wa.write(b"ping %d\n" % i)
        await wa.drain()
        line = await rb.readline()
        wb.write(line.replace(b"ping", b"pong"))
        await wb.drain()
        assert await ra.readline() == b"pong %d\n" % i
    await asyncio.sleep(0.01)
    assert await asyncio.to_thread(lambda: 6 * 7) == 42
    wa.close()
    wb.close()


@check("asyncio")
def _():
    asyncio.run(stream_roundtrip())
    return "streams over socketpair, sleep, to_thread"


@check("uvloop")
def _():
    import uvloop
    uvloop.run(stream_roundtrip())
    return f"uvloop {uvloop.__version__}"


def refused(fn):
    # Процесс не создан, программа получила OSError. Ядро отвечает EACCES;
    # errno, который видит Python, может перетереть код после неудачного
    # fork (обработчики os.register_at_fork) — его только показываем.
    try:
        fn()
    except OSError as e:
        return errno.errorcode.get(e.errno, str(e.errno))
    raise AssertionError("started a process")


@check("no-processes")
def _():
    import multiprocessing, subprocess
    got = {
        "os.fork": refused(os.fork),
        "subprocess": refused(lambda: subprocess.run([sys.executable, "-c", "pass"])),
    }

    def pool():
        with multiprocessing.Pool(2) as p:
            p.map(abs, [-1])
    got["multiprocessing"] = refused(pool)
    return ", ".join(f"{k}: {v}" for k, v in got.items())


@check("process-probes")
def _():
    # Библиотеки, которые запускают программы, но обходятся без них
    # (celery: platform.processor, uuid.getnode; WeasyPrint: find_library).
    import ctypes.util, platform, uuid
    node = uuid.getnode()
    lib = ctypes.util.find_library("definitely-missing")
    return f"processor={platform.processor()!r}, getnode={node:#x}, find_library={lib}"


@check("pause")
def _():
    import signal
    got = []
    signal.signal(signal.SIGUSR1, lambda *a: got.append(1))
    # Обработчик Python выполняет главный поток, поэтому сигнал — ему.
    main = threading.get_ident()
    threading.Timer(0.2, lambda: signal.pthread_kill(main, signal.SIGUSR1)).start()
    signal.pause()
    assert got == [1], got
    return f"dont_write_bytecode={sys.dont_write_bytecode}"


@check("interfaces")
def _():
    # getifaddrs из glibc: Home Assistant на отказе не открывает порт.
    import ctypes
    import socket
    libc, first = ctypes.CDLL(None, use_errno=True), ctypes.c_void_p()
    assert libc.getifaddrs(ctypes.byref(first)) == 0, os.strerror(ctypes.get_errno())
    libc.freeifaddrs(first)
    names = [name for _, name in socket.if_nameindex()]
    assert "lo" in names, names
    # Список из одной петли не должен отменять IPv4 у getaddrinfo.
    got = socket.getaddrinfo("127.0.0.1", 80, socket.AF_INET, socket.SOCK_STREAM, 0, socket.AI_ADDRCONFIG)
    assert got[0][4] == ("127.0.0.1", 80), got
    return " ".join(names)


@check("cpu-number")
def _():
    # На Linux — vDSO, у WS-OS — вызов getcpu: его зовут uvloop и gRPC.
    import ctypes
    cpu = ctypes.CDLL(None).sched_getcpu()
    assert cpu >= 0, cpu


@check("data")
def _():
    import msgspec, orjson
    from pydantic import BaseModel
    from sqlalchemy import String, create_engine, select
    from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column

    class Base(DeclarativeBase):
        pass

    class User(Base):
        __tablename__ = "users"
        id: Mapped[int] = mapped_column(primary_key=True)
        name: Mapped[str] = mapped_column(String(50))

    path = os.path.join(DIR, "sa.db")
    if os.path.exists(path):
        os.unlink(path)
    eng = create_engine(f"sqlite:///{path}")
    Base.metadata.create_all(eng)
    with Session(eng) as s:
        s.add_all([User(name=f"u{i}") for i in range(1000)])
        s.commit()
        rows = s.scalars(select(User).where(User.id < 100)).all()

    class U(BaseModel):
        id: int
        name: str

    class M(msgspec.Struct):
        id: int
        name: str

    blob = orjson.dumps([U(id=r.id, name=r.name).model_dump() for r in rows])
    n = len(msgspec.json.decode(blob, type=list[M]))
    assert n == 99, n
    return "SQLAlchemy, pydantic, orjson, msgspec"


@check("security")
def _():
    import datetime
    import bcrypt, jwt
    from argon2 import PasswordHasher
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.x509.oid import NameOID
    k, n = AESGCM.generate_key(bit_length=256), os.urandom(12)
    assert AESGCM(k).decrypt(n, AESGCM(k).encrypt(n, b"data", None), None) == b"data"
    sk = ed25519.Ed25519PrivateKey.generate()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "wsos")])
    now = datetime.datetime.now(datetime.timezone.utc)
    (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(sk.public_key())
     .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1)).sign(sk, None))
    assert bcrypt.checkpw(b"pw", bcrypt.hashpw(b"pw", bcrypt.gensalt(rounds=8)))
    ph = PasswordHasher(time_cost=1, memory_cost=8192, parallelism=2)
    assert ph.verify(ph.hash("pw"), "pw")
    assert jwt.decode(jwt.encode({"sub": "1"}, "k" * 32, algorithm="HS256"), "k" * 32, algorithms=["HS256"]) == {"sub": "1"}
    return "AES-GCM, Ed25519, X.509, bcrypt, argon2, JWT"


@check("timezone")
def _():
    # База поясов в rootfs (tools/zoneinfo.sh) и TZ из ключа timezone манифеста.
    import datetime, zoneinfo
    noon = datetime.datetime(2026, 7, 1, 12, tzinfo=datetime.timezone.utc)
    assert noon.astimezone(zoneinfo.ZoneInfo("UTC")).hour == 12
    assert noon.astimezone(zoneinfo.ZoneInfo("Asia/Tokyo")).hour == 21
    tz = os.environ.get("TZ")
    if tz == "Europe/Moscow":
        # libc (localtime) читает тот же файл базы.
        assert time.localtime(noon.timestamp()).tm_hour == 15, time.localtime(noon.timestamp())
        assert noon.astimezone().utcoffset() == datetime.timedelta(hours=3)
    return f"TZ={tz}, localtime {time.strftime('%H:%M %Z', time.localtime(noon.timestamp()))}"


@check("json-env")
def _():
    info = {"version": sys.version.split()[0], "executable": sys.executable, "prefix": sys.prefix,
            "cpus": os.cpu_count(), "tz": time.tzname[0]}
    return json.dumps(info)


print(f"python check done: {failed} failed", flush=True)
sys.exit(1 if failed else 0)
