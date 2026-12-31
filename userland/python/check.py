# Самопроверка CPython на WS-OS (tools/test-python.sh): каждая проверка
# печатает "ok <имя>" или "FAIL <имя>: <ошибка>", в конце — "python check done".
# Работает и на хосте (так снимается трасса для профиля python).
#   check.py [каталог для файлов]  — по умолчанию /tmp
import asyncio, errno, hashlib, json, os, sqlite3, sys, tempfile, threading, time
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


@check("callbacks")
def _():
    # Функция Python, которую зовёт C: libffi готовит для неё код.
    import ctypes
    kind = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int))
    row = (ctypes.c_int * 5)(5, 1, 4, 2, 3)
    try:
        order = kind(lambda a, b: a[0] - b[0])
    except MemoryError:
        return "refused"
    ctypes.CDLL(None).qsort(row, 5, 4, order)
    assert list(row) == [1, 2, 3, 4, 5], list(row)


@check("new code")
def _():
    # Своя исполняемая память и записанный файл: на WS-OS без jit — отказ.
    import mmap
    told = []

    def attempt(what, fd, **how):
        try:
            mmap.mmap(fd, 4096, **how).close()
            told.append(what + " allowed")
        except PermissionError:
            told.append(what + " refused")

    attempt("memory", -1, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
    with tempfile.TemporaryFile(dir=DIR) as f:
        f.write(bytes(4096))
        f.flush()
        attempt("written file", f.fileno(), flags=mmap.MAP_PRIVATE, prot=mmap.PROT_READ | mmap.PROT_EXEC)
    return ", ".join(told)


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


@check("interfaces-go")
def _():
    # Go спрашивает адреса новым сокетом и телом в 1 байт (syscall.NetlinkRIB):
    # lnd на отказе не выписывает себе сертификат. Запрос libc длиннее, и ему
    # без вопроса об интерфейсах — отказ: см. AI_ADDRCONFIG выше.
    import socket
    import struct

    def ask(ty, body):
        with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0) as s:
            s.bind((0, 0))
            s.sendto(struct.pack("=IHHII", 16 + len(body), ty, 0x301, 1, 0) + body, (0, 0))
            data = s.recv(4096)
            size, kind, _, seq, pid = struct.unpack("=IHHII", data[:16])
            assert (seq, pid) == (1, s.getsockname()[0]), data
            return kind, data[16:size]

    kind, link = ask(18, b"\0")
    assert kind == 16 and b"lo\0" in link, (kind, link)
    kind, addr = ask(22, b"\0")
    assert kind == 20 and bytes([127, 0, 0, 1]) in addr, (kind, addr)
    # if-watch (libp2p, Rust): подписка на адреса, вопрос и ответ через epoll.
    import select
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW | socket.SOCK_NONBLOCK, 0) as s, select.epoll() as ep:
        s.bind((0, 0x110))
        ep.register(s, select.EPOLLIN | select.EPOLLET)
        assert ep.poll(0.05) == [], "событий до вопроса нет"
        s.sendto(struct.pack("=IHHII", 24, 22, 0x301, 1, 0) + b"\0" * 8, (0, 0))
        assert ep.poll(5) == [(s.fileno(), select.EPOLLIN)], "ответ не разбудил epoll"
        assert bytes([127, 0, 0, 1]) in s.recv(4096)
        assert ep.poll(0.05) == []
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0) as s:
        try:
            s.bind((0, 0x40))
        except PermissionError:
            pass
        else:
            raise AssertionError("подписка на маршруты")
    try:
        ask(22, b"\0" * 4)
    except OSError as e:
        return "lo 127.0.0.1, " + errno.errorcode[e.errno]
    raise AssertionError("адреса без вопроса об интерфейсах")


@check("cpu-clocks")
def _():
    # clock_getcpuclockid: номер процесса внутри номера часов (рантайм Haskell).
    own = time.pthread_getcpuclockid(threading.get_ident())
    me, other = (~os.getpid() << 3) | 2, (~(os.getpid() + 100000) << 3) | 2
    assert time.clock_getres(own) > 0 and time.clock_getres(me) > 0
    assert 0 < time.clock_gettime(own) <= time.clock_gettime(me) + 0.05
    try:
        time.clock_gettime(other)
    except OSError as e:
        return errno.errorcode[e.errno]
    raise AssertionError("часы чужого процесса")


@check("read-hints")
def _():
    # Pebble (geth) и RocksDB зовут readahead уже в работе.
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    libc.readahead.argtypes = [ctypes.c_int, ctypes.c_int64, ctypes.c_size_t]
    r, w = os.pipe()
    with open(__file__, "rb") as f:
        assert libc.readahead(f.fileno(), 0, 4096) == 0, os.strerror(ctypes.get_errno())
        os.posix_fadvise(f.fileno(), 0, 4096, os.POSIX_FADV_WILLNEED)
    refused = libc.readahead(r, 0, 4096), ctypes.get_errno()
    os.close(r)
    os.close(w)
    assert refused == (-1, errno.EINVAL), refused


@check("own-number")
def _():
    # sysinfo (Rust), psutil и procfs (Go) ищут себя по номеру, а не по self.
    me = os.getpid()
    with open(f"/proc/{me}/stat") as f:
        assert int(f.read().split()[0]) == me
    assert os.readlink(f"/proc/{me}/exe") == os.readlink("/proc/self/exe")
    assert os.path.exists(f"/proc/{me}/statm") and not os.path.exists(f"/proc/{me + 100000}/stat")
    # Список дескрипторов: закрытые во время чтения не сбивают остальных.
    a, b = os.open("/dev/null", os.O_RDONLY), os.open("/dev/null", os.O_RDONLY)
    with os.scandir("/proc/self/fd") as listed:
        os.close(a)
        fds = {int(e.name) for e in listed}
    assert {0, 1, 2, b} <= fds and a not in fds, (a, b, fds)
    assert set(map(int, os.listdir(f"/proc/{me}/fd"))) >= {0, 1, 2, b}
    os.close(b)
    assert str(b) not in os.listdir("/dev/fd") or os.readlink(f"/proc/self/fd/{b}") == "/proc/self/fd"
    return "stat, statm, exe, fd"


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
