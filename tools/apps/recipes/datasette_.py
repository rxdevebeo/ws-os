"""Datasette: SQLite на томе, запись — готовым запросом."""
import json
from _py import PyApp


class Recipe(PyApp):
    versions = ("0.65.6", "0.65.7")
    services = ()
    variants = ("l",)
    memory = 256

    def build(self, b):
        self.pip(b, "datasette=={V}")
        q = {"databases": {"app": {"queries": {"add": {"sql": "insert into notes (title) values (:title)", "write": True}, "find": {"sql": "select title from notes where title = :title"}}}}}
        (b.out / "metadata.json").write_text(json.dumps(q))
        (b.out / "ready.py").write_text("import sqlite3\nd = sqlite3.connect('/data/app.db')\nd.execute('pragma journal_mode = wal')\nd.execute('create table if not exists notes (id integer primary key, title text)')\nd.commit()\n")
        self.finish(b)

    def programs(self, v):
        return {"ready": self.run(v, "{HERE}/ready.py", job=True),
                "": self.run(v, "-m", "datasette", "serve", "/data/app.db", "-m", "{HERE}/metadata.json", "-h", "127.0.0.1", "-p", "{PORT}")}

    def main(self, s):
        self.write(s, "hello")
        s.http("GET", "/app/notes").find("(hello)")
        assert s.http("GET", "/app.json?sql=select+count(*)+as+n+from+notes").json["rows"]

    def write(self, s, mark):
        a = s.http("POST", "/app/add?_json=1", form={"title": mark}, headers={"Accept": "application/json"}, timeout=15).json
        assert a["ok"], a

    def has(self, s, mark):
        return bool(s.http("GET", f"/app/find.json?title={mark}").json["rows"])
