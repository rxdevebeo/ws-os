"""Directus: своя коллекция, записи через REST; у p кэш и очереди — в Valkey."""
from _node import NodeApp


class Recipe(NodeApp):
    versions = ("12.7.0", "12.8.0")
    services = ("pg", "valkey")
    entry = "stand.cjs"
    synced = "last"
    binary = "/app/directus/_node"
    memory = 768
    health = "/server/ping"

    def build(self, b):
        b.sh("docker image inspect directus/directus:$V >/dev/null 2>&1 || docker pull -q directus/directus:$V; c=$(docker create directus/directus:$V); trap 'docker rm $c >/dev/null' EXIT; docker cp -q $c:/directus/. $OUT/; docker cp -q $c:/usr/local/bin/node $OUT/_node; mkdir $OUT/_lib; docker cp -qL $c:/usr/lib/libatomic.so.1 $OUT/_lib/; "
             "find $OUT/node_modules -name '*.node' | grep -E 'darwin|win32|freebsd|arm|linux-[a-z0-9]*-gnu' | xargs -r rm -f")
        self.launcher(b)
        # cli.js сначала идёт в npm за новой версией: здесь это лишнее.
        (b.out / "stand.cjs").write_text("for (const d of ['uploads', 'extensions']) require('node:fs').mkdirSync('/data/' + d, { recursive: true });\nimport('@directus/api/cli/run.js');\n")

    def programs(self, v):
        t = self.target
        env = {"SECRET": self.pw, "PUBLIC_URL": self.site, "HOST": "127.0.0.1", "PORT": "{PORT}", "ADMIN_EMAIL": "root@example.com", "ADMIN_PASSWORD": self.pw, "TELEMETRY": "false", "ACCESS_TOKEN_TTL": "1d",
               "STORAGE_LOCAL_ROOT": "/data/uploads", "EXTENSIONS_PATH": "/data/extensions", "TEMP_PATH": "/tmp/directus", "NODE_ENV": "production", "LD_LIBRARY_PATH": "/app/directus/_lib"}
        if v == "l":
            env |= {"DB_CLIENT": "sqlite3", "DB_FILENAME": "/data/data.db"}
        else:
            env |= {"DB_CLIENT": "pg", "DB_HOST": t.host, "DB_PORT": "5432", "DB_DATABASE": "directus", "DB_USER": "directus", "DB_PASSWORD": self.pw,
                    "CACHE_ENABLED": "true", "CACHE_AUTO_PURGE": "true", "CACHE_STORE": "redis", "REDIS": f"redis://:{self.pw}@{t.host}:6379/{self.db}"}
        web = self.run(env)
        return {"": web | {"command": [*web["command"], "start"]}, "bootstrap": web | {"command": [*web["command"], "bootstrap"], "job": True, "kernel_heap_kib": 8192}}

    def setup(self, s):
        s.http.headers["Authorization"] = "Bearer " + s.http("POST", "/auth/login", {"email": "root@example.com", "password": s.pw}).json["data"]["access_token"]
        if s.http("GET", "/collections/notes", ok=None).status != 200:
            s.http("POST", "/collections", {"collection": "notes", "schema": {}, "meta": {}, "fields": [{"field": "id", "type": "integer", "schema": {"is_primary_key": True, "has_auto_increment": True}, "meta": {}}, {"field": "title", "type": "string", "schema": {}, "meta": {}}]}, timeout=60)

    def main(self, s):
        self.write(s, "hello")
        assert self.has(s, "hello")
        s.http("POST", "/files", form={"title": "hello"}, files={"file": ("a.txt", b"text", "text/plain")})
        s.http("GET", "/admin/").find("(<html|<!DOCTYPE html|<!doctype html)")

    def write(self, s, mark):
        s.http("POST", "/items/notes", {"title": mark}, timeout=15)

    def has(self, s, mark):
        return bool(s.http("GET", f"/items/notes?filter[title][_eq]={mark}&limit=1").json["data"])
