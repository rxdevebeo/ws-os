# FastAPI на WS-OS (tools/test-python.sh): JSON с валидацией pydantic, SQLite
# в файле из пула потоков, загрузка multipart, номер экземпляра.
import hashlib, os, sqlite3, threading

from fastapi import FastAPI, UploadFile
from pydantic import BaseModel

# У каждого экземпляра своя база: SQLite в режиме WAL не делят процессы.
DB = os.path.join(os.environ.get("DATA_DIR", "/tmp"), f"api-{os.environ.get('WSOS_INSTANCE', '0')}.db")
app = FastAPI()
_local = threading.local()


def db():
    # Соединение на поток пула: sqlite3 не делит соединение между потоками.
    c = getattr(_local, "db", None)
    if c is None:
        c = _local.db = sqlite3.connect(DB, timeout=10)
        c.execute("pragma journal_mode=wal")
        c.execute("create table if not exists hits(instance text, n integer)")
    return c


class Item(BaseModel):
    name: str
    qty: int


@app.get("/")
def root():
    return {"hello": "python on wsos", "instance": os.environ.get("WSOS_INSTANCE")}


@app.get("/healthz")
def healthz():
    return {"ok": True}


@app.post("/items")
def items(item: Item):
    return {"name": item.name, "total": item.qty * 2}


@app.post("/hit")
def hit():
    c = db()
    c.execute("insert into hits values(?, 1)", (os.environ.get("WSOS_INSTANCE", "?"),))
    c.commit()
    return {"hits": c.execute("select count(*) from hits").fetchone()[0]}


@app.get("/hash/{n}")
async def hash_(n: int):
    return {"sha256": hashlib.sha256(b"x" * min(n, 10_000_000)).hexdigest()}


@app.post("/upload")
async def upload(file: UploadFile):
    h, size = hashlib.sha256(), 0
    while chunk := await file.read(65536):
        h.update(chunk)
        size += len(chunk)
    return {"size": size, "sha256": h.hexdigest()}
