"""Flask: заметки; у p запись уходит в очередь RQ (Valkey), рабочий без fork."""
import time
from _py import PyApp

MAIN = '''import os
from flask import Flask, jsonify, request
from sqlalchemy import create_engine, text
E = os.environ
P = bool(E.get("DB_HOST"))
def link():
    import psycopg
    return psycopg.connect(host=E["DB_HOST"], port=E["DB_PORT"], dbname=E["DB_NAME"], user=E["DB_USER"], password=E["DB_PASSWORD"], connect_timeout=5)
db = create_engine("postgresql+psycopg://", creator=link, pool_pre_ping=True, pool_size=5) if P else create_engine("sqlite:////data/app.db", connect_args={"timeout": 10})
def add_later(title):
    # Отложенный повтор RQ запускает только его планировщик, а тот — через fork.
    try: add(title)
    except Exception:
        import time
        time.sleep(1)
        raise
def add(title):
    with db.begin() as c:
        c.execute(text("insert into notes values (:t) on conflict (title) do nothing"), {"t": title})
def redis():
    import redis as r
    tls = {"ssl": True, "ssl_ca_certs": E["DB_CA"]} if E.get("DB_CA") else {}
    return r.Redis(host=E["REDIS_HOST"], port=int(E["REDIS_PORT"]), password=E["REDIS_PASSWORD"], db=int(E["REDIS_DB"]), socket_connect_timeout=4, health_check_interval=10, **tls)
def queue():
    from rq import Queue, Retry
    global _q
    try: return _q
    except NameError: _q = Queue(connection=redis()); return _q
app = Flask(__name__)
@app.get("/")
def home():
    with db.connect() as c: return f"<h1>notes: {c.execute(text('select count(*) from notes')).scalar()}</h1>"
@app.get("/api/notes")
def find():
    with db.connect() as c: return jsonify([r[0] for r in c.execute(text("select title from notes where title = :t"), {"t": request.args["title"]})])
@app.post("/api/notes")
def post():
    title = request.json["title"]
    if P:
        from rq import Retry
        queue().enqueue("notes.add_later", title, retry=Retry(max=300), result_ttl=0)
    else: add(title)
    return {"title": title}
'''
READY = '''import os, sys
sys.path[:0] = [os.environ["APP_DIR"]]
import notes
with notes.db.begin() as c: c.execute(notes.text("create table if not exists notes (title varchar(200) primary key)"))
'''
# Valkey отдаёт задание и соединению, оборванному сбросом питания. RQ находит такие
# между ожиданиями новых заданий, а одно ожидание длится worker_ttl - 15 с.
WORKER = '''import os, sys, time
sys.path[:0] = [os.environ["APP_DIR"]]
import notes
from rq import SimpleWorker, Queue
while True:
    try:
        SimpleWorker([Queue(connection=notes.redis())], connection=notes.redis(), maintenance_interval=20, worker_ttl=35).work(with_scheduler=False, logging_level="WARNING")
        break
    except Exception as e:
        print("worker:", e, flush=True); time.sleep(1)
'''


class Recipe(PyApp):
    versions = ("3.1.2", "3.1.3")
    services = ("pg", "valkey")
    public = True
    files = {"notes.py": MAIN, "ready.py": READY, "worker.py": WORKER}

    def build(self, b):
        for path, text in self.files.items():
            (b.out / path).write_text(text)
        self.pip(b, "flask=={V}", "rq==3.1.0", "redis==8.2.1", "sqlalchemy==2.1.10", "psycopg[binary]==3.3.10", "uvicorn==0.58.0")
        self.finish(b)

    def env(self, v):
        t = self.target
        e = super().env(v)
        if v == "p":
            e |= {"REDIS_HOST": t.host, "REDIS_PORT": str(t.port("valkey")), "REDIS_PASSWORD": self.pw, "REDIS_DB": str(self.db)}
            if t.public:
                e["DB_CA"] = "/etc/stand-ca.pem"
        return e

    def programs(self, v):
        p = {"ready": self.run(v, "{HERE}/ready.py", job=True), "": self.run(v, "{HERE}/serve.py", "notes:app", "wsgi")}
        return p | ({"worker": self.run(v, "{HERE}/worker.py", data=None)} if v == "p" else {})

    def main(self, s):
        self.write(s, "hello")
        assert self.has(s, "hello")
        s.http("GET", "/").find(r"(notes: \d+)")

    def write(self, s, mark):
        s.http("POST", "/api/notes", {"title": mark}, timeout=10)

    # Задание, взятое в работу перед сбросом питания, RQ возвращает в очередь
    # только по сроку: полторы минуты без вестей от рабочего и обход очередей.
    def has(self, s, mark):
        for _ in range(360):
            if s.http("GET", f"/api/notes?title={mark}").json:
                return True
            time.sleep(0.5)
        return False
