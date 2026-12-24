"""Docmost: база знаний с совместной правкой."""
from _node import NodeApp


class Recipe(NodeApp):
    versions = ("0.98.1", "0.98.2")
    services = ("pg", "valkey")
    variants = ("p",)
    public = True
    where = "/apps/server"
    entry = "dist/main.js"
    memory = 1024
    # После потери Redis прежний процесс не успевает выйти по SIGTERM за 10 с.
    usual = r"exited with code 137"
    # Разбор PDF собран только под glibc, поэтому Node — из образа; вид libc
    # загрузчик модуля узнаёт по /usr/bin/ldd базы, а там musl: путь задан прямо.
    binary = "/app/docmost/_node"
    flags = ("--no-webstorage",)
    health = "/api/health/live"

    def build(self, b):
        b.sh("docker image inspect docmost/docmost:$V >/dev/null 2>&1 || docker pull -q docmost/docmost:$V; c=$(docker create docmost/docmost:$V); trap 'docker rm $c >/dev/null' EXIT; docker cp -q $c:/app/. $OUT/; rm -rf $OUT/data; ln -s /data $OUT/data; docker cp -q $c:/usr/bin/node $OUT/_node; mkdir $OUT/_lib; for l in libstdc++.so.6 libgcc_s.so.1 libatomic.so.1; do docker cp -qL $c:/usr/lib/x86_64-linux-gnu/$l $OUT/_lib/$l; done; cp $(find $OUT/node_modules/.pnpm -name pdf-inspector.linux-x64-gnu.node | head -1) $OUT/_lib/pdf.node")
        self.launcher(b)

    def programs(self, v):
        t = self.target
        env = {"APP_URL": self.site, "APP_SECRET": self.pw, "PORT": "{PORT}", "HOST": "127.0.0.1", "LD_LIBRARY_PATH": "/app/docmost/_lib", "NAPI_RS_NATIVE_LIBRARY_PATH": "/app/docmost/_lib/pdf.node", "DATABASE_URL": f"postgresql://docmost:{self.pw}@{t.host}:5432/docmost",
               "REDIS_URL": f"redis://:{self.pw}@{t.host}:{t.port('valkey')}/{self.db}", "STORAGE_DRIVER": "local", "MAIL_DRIVER": "smtp", "SMTP_HOST": "127.0.0.1", "SMTP_PORT": "1025",
               "DISABLE_TELEMETRY": "true"}
        if t.public:
            env |= {"DATABASE_URL": env["DATABASE_URL"] + "?sslmode=verify-full", "REDIS_URL": env["REDIS_URL"].replace("redis:", "rediss:"), "NODE_EXTRA_CA_CERTS": "/etc/stand-ca.pem"}
        # При старте вписывает настройки в собранную страницу.
        return {"": self.run(env, writable=["/app/docmost/apps/client/dist"])}

    def setup(self, s):
        s.http.jar.clear()
        who = {"email": "root@example.com", "password": s.admin}
        if not s.memo.get("ready"):
            s.http("POST", "/api/auth/setup", who | {"name": "Root", "workspaceName": "Stand"}, timeout=60)
            s.memo["ready"] = 1
            s.http.jar.clear()
        s.http("POST", "/api/auth/login", who, timeout=60)
        if "space" not in s.memo:
            s.memo["space"] = s.http("POST", "/api/spaces", {"limit": 5}).json["data"]["items"][0]["id"]

    def main(self, s):
        self.write(s, "hello")
        assert self.has(s, "hello")
        s.http("GET", "/login").find("(<html|<!doctype html|<!DOCTYPE html)")

    def write(self, s, mark):
        s.http("POST", "/api/pages/create", {"title": mark, "spaceId": s.memo["space"]}, timeout=15)

    def has(self, s, mark):
        return mark in s.http("POST", "/api/search", {"query": mark, "spaceId": s.memo["space"]}).text
