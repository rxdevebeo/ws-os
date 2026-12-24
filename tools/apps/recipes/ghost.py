"""Ghost: запись, черновик, страница блога."""
from _node import NodeApp


class Recipe(NodeApp):
    versions = ("6.84.2", "6.85.0")
    services = ("mysql",)
    entry = "index.js"
    # Берёт свою же иконку по внешнему адресу; без базы выходит и ждёт перезапуска.
    usual = r"connect EACCES 10\.78\.1\.10:|exited with code \d|crash loop|not confirmed"
    where = "/current"

    def build(self, b):
        b.image(f"ghost:{b.v}-alpine", ("/var/lib/ghost/current/.", "current/"), ("/var/lib/ghost/content.orig/.", "content/"))
        self.launcher(b)
        # Темы и картинки — на том: их меняет панель.
        (b.out / "seed.cjs").write_text("const { cpSync } = require('node:fs');\nfor (const from of ['/app/ghost/current/content', '/app/ghost/content']) cpSync(from, '/data/content', { recursive: true, filter: (f) => !/^.app.ghost.content.themes./.test(f) });\n")

    def programs(self, v):
        env = {"url": self.site, "server__host": "127.0.0.1", "server__port": "{PORT}", "paths__contentPath": "/data/content", "logging__transports": '["stdout"]',
               "security__staffDeviceVerification": "false", "privacy__useUpdateCheck": "false", "mail__transport": "SMTP", "mail__options__host": "10.78.1.20", "mail__options__port": "1025"}
        if v == "l":
            env |= {"database__client": "sqlite3", "database__connection__filename": "/data/ghost.db", "database__useNullAsDefault": "true"}
        else:
            env |= {"database__client": "mysql", "database__connection__host": self.target.host, "database__connection__port": "3307", "database__connection__user": "ghost",
                    "database__connection__password": self.pw, "database__connection__database": "ghost"}
        return {"": self.run(env), "seed": dict(job=True, command=["/bin/node", "/app/ghost/seed.cjs"])}

    def setup(self, s):
        api = "/ghost/api/admin"
        s.http.headers |= {"Origin": s.http.base, "Accept-Version": "v6.0"}
        if not s.http("GET", api + "/authentication/setup/").json["setup"][0]["status"]:
            s.http("POST", api + "/authentication/setup/", {"setup": [{"name": "Root", "email": "root@example.com", "password": s.pw + "Aa1", "blogTitle": "Stand"}]}, timeout=60)
        s.http("POST", api + "/session/", {"username": "root@example.com", "password": s.pw + "Aa1"})

    def main(self, s):
        self.write(s, "hello-ghost")
        s.http("GET", "/hello-ghost/").find("(hello-ghost)")
        s.http("GET", "/").find("(Stand)")
        s.http("GET", "/ghost/").find("(<html|<!DOCTYPE|<!doctype)")

    def write(self, s, mark):
        s.http("POST", "/ghost/api/admin/posts/", {"posts": [{"title": mark, "status": "published"}]}, timeout=15)

    def has(self, s, mark):
        return s.http("GET", f"/{mark.lower()}/", ok=None).status == 200
