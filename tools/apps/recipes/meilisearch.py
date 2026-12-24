"""Meilisearch: документы, поиск с опечаткой. База LMDB — файл, отображённый в память."""
import time
from group import App, Failed


class Recipe(App):
    versions = ("1.60.1", "1.60.2")
    variants = ("l",)
    health = "/health"
    alone = True  # LMDB занята вторым процессом

    def build(self, b):
        name = b.fetch(f"https://github.com/meilisearch/meilisearch/releases/download/v{b.v}/meilisearch-linux-amd64")
        b.sh(f"install -m 755 {name} $OUT/meilisearch")

    def programs(self, v):
        env = {"MEILI_DB_PATH": "/data/ms", "MEILI_DUMP_DIR": "/data/dumps", "MEILI_SNAPSHOT_DIR": "/data/snapshots", "MEILI_HTTP_ADDR": "127.0.0.1:{PORT}", "MEILI_MASTER_KEY": self.pw, "MEILI_ENV": "production",
               "MEILI_NO_ANALYTICS": "true", "MEILI_MAX_INDEXING_MEMORY": "128Mb", "MEILI_MAX_INDEXING_THREADS": "2", "MEILI_UPGRADE_DB": "true"}
        return {"": dict(profile="cgo", command=["/app/meilisearch/meilisearch"], env=env, file_locks=True, memory_mib=768)}

    def setup(self, s):
        s.http.headers["Authorization"] = "Bearer " + s.pw

    def add(self, s, docs, timeout=20):
        task = s.http("POST", "/indexes/notes/documents?primaryKey=id", docs, timeout=timeout).json["taskUid"]
        for _ in range(100):
            a = s.http("GET", f"/tasks/{task}", timeout=timeout).json
            if a["status"] == "succeeded":
                return
            if a["status"] == "failed":
                raise Failed(str(a["error"])[:300])
            time.sleep(0.2)
        raise Failed("задача не закончилась")

    def main(self, s):
        self.add(s, [{"id": f"n{n}", "title": f"document number {n}", "text": "lorem ipsum " * 20} for n in range(2000)] + [{"id": "x1", "title": "interstellar journey"}])
        assert s.http("POST", "/indexes/notes/search", {"q": "intersteler"}).json["hits"][0]["id"] == "x1"

    def write(self, s, mark):
        self.add(s, [{"id": mark, "title": mark}])

    def has(self, s, mark):
        return s.http("GET", f"/indexes/notes/documents/{mark}", ok=None).status == 200
