"""Outline: база знаний; очереди и совместная правка — через Valkey."""
import hashlib
from _node import NodeApp


class Recipe(NodeApp):
    versions = ("1.14.0", "1.14.1")
    services = ("pg", "valkey")
    variants = ("p",)
    entry = "stand.cjs"
    memory = 1024
    health = "/_health"

    def build(self, b):
        b.sh("docker image inspect outlinewiki/outline:$V >/dev/null 2>&1 || docker pull -q outlinewiki/outline:$V; c=$(docker create outlinewiki/outline:$V); trap 'docker rm $c >/dev/null' EXIT; docker cp -q $c:/opt/outline/. $OUT/; rm -rf $OUT/node_modules/@datadog/pprof/prebuilds")
        self.launcher(b)
        # Главный процесс Outline только следит за рабочими (cluster): здесь
        # рабочий один и живёт в самой программе, за ним следит WS-OS.
        (b.out / "stand.cjs").write_text("// Переменные вида X_FILE Outline читает как X из файла: SSL_CERT_FILE — не его.\ndelete process.env.SSL_CERT_FILE;\nconst { ClusterManager } = require('./build/server/utils/ClusterManager');\nClusterManager.start = ({ worker }) => worker(1, () => {});\nrequire('./build/server/index.js');\n")

    def programs(self, v):
        t = self.target
        key = hashlib.sha256(self.pw.encode()).hexdigest()
        env = {"SECRET_KEY": key, "UTILS_SECRET": key[::-1], "URL": self.site, "HOST": "127.0.0.1", "PORT": "{PORT}", "DATABASE_URL": f"postgres://outline:{self.pw}@{t.host}:5432/outline", "PGSSLMODE": "disable", "REDIS_URL": f"redis://:{self.pw}@{t.host}:6379/{self.db}",
               "FILE_STORAGE": "local", "FILE_STORAGE_LOCAL_ROOT_DIR": "/data", "FORCE_HTTPS": "false", "ENABLE_UPDATES": "false", "WEB_CONCURRENCY": "1", "RATE_LIMITER_ENABLED": "false", "LOG_LEVEL": "info"}
        web = self.run(env)
        move = self.run(env, "node_modules/sequelize-cli/lib/sequelize")
        return {"": web, "migrate": move | {"command": [*move["command"], "db:migrate", "--env", "production-ssl-disabled"], "job": True}}

    def setup(self, s):
        if "token" not in s.memo:
            s.http("POST", "/api/installation.create", {"teamName": "Stand", "userName": "Root", "userEmail": "root@example.com"}, timeout=60)
            s.memo["token"] = next(c.value for c in s.http.jar if c.name == "accessToken")
        s.http.jar.clear()
        s.http.headers["Authorization"] = "Bearer " + s.memo["token"]
        if "place" not in s.memo:
            s.memo["place"] = s.http("POST", "/api/collections.create", {"name": "Stand"}).json["data"]["id"]

    def main(self, s):
        self.write(s, "hello")
        assert self.has(s, "hello")
        s.http("GET", "/", headers={"Accept": "text/html"}).find("(<html|<!DOCTYPE html|<!doctype html)")

    def write(self, s, mark):
        s.http("POST", "/api/documents.create", {"title": mark, "text": "text " + mark, "collectionId": s.memo["place"], "publish": True}, timeout=15)

    def has(self, s, mark):
        return mark in s.http("POST", "/api/documents.search_titles", {"query": mark}).text
