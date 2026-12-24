"""NodeBB: форум. Стили и скрипты собираются до выпуска: сборка запускает другие процессы."""
from _node import NodeApp


class Recipe(NodeApp):
    versions = ("4.17.0", "4.17.1")
    services = ("pg",)
    variants = ("p",)
    memory = 768
    usual = r"webinstall\.log refused|exited with code 1\b"  # без базы NodeBB выходит и ждёт перезапуска

    def build(self, b):
        from group import password, stand
        b.unpack(f"https://github.com/NodeBB/NodeBB/archive/refs/tags/v{b.v}.tar.gz", strip=1)
        # Сборке нужна настроенная база: список плагинов и темы лежит в ней.
        stand("app", "nodebbbuild", "60")
        env = self.settings("http://127.0.0.1:4567", "127.0.0.1", "nodebbbuild", password())
        (b.tmp / "setup.env").write_text("".join(f"{k}={x}\n" for k, x in env.items()))
        self.node(b, "cp install/package.json package.json && npm install --omit=dev --no-audit --no-fund && node app.js --setup --skip-build && node nodebb build && rm -f config.json", args="--env-file setup.env")
        self.launcher(b)

    def settings(self, url, host, base, pw):
        return {"NODEBB_URL": url, "NODEBB_ADMIN_USERNAME": "root", "NODEBB_ADMIN_PASSWORD": pw, "NODEBB_ADMIN_EMAIL": "root@example.com", "NODEBB_DB": "postgres", "NODEBB_DB_HOST": host, "NODEBB_DB_PORT": "5432",
                "NODEBB_DB_USER": base, "NODEBB_DB_PASSWORD": pw, "NODEBB_DB_NAME": base}

    def programs(self, v):
        t = self.target
        env = {"config": "/data/config.json", "upload_path": "/data/uploads", "bind_address": "127.0.0.1", "port": "{PORT}"}
        prepare = self.run(env | self.settings(self.site, t.host, "nodebb", self.pw))
        # Пул — 20 соединений с базой: у задания по умолчанию памяти ядра хватает на 18.
        prepare["command"] += ["--setup", "--skip-build"]
        # При старте кладёт рядом со сборкой шрифты и список языков, заново собирает эмодзи.
        return {"": self.run(env, writable=["/app/nodebb/build", "/app/nodebb/node_modules/nodebb-plugin-emoji/build"]), "setup": prepare | dict(job=True, kernel_heap_kib=8192)}

    def setup(self, s):
        s.http.headers["x-csrf-token"] = s.http("GET", "/api/config").json["csrf_token"]
        s.http("POST", "/login", {"username": "root", "password": s.pw})
        s.http.headers["x-csrf-token"] = s.http("GET", "/api/config").json["csrf_token"]

    def main(self, s):
        self.write(s, "hello topic")
        assert self.has(s, "hello topic")
        s.http("GET", "/").find("(<html|<!DOCTYPE html)")
        s.http("GET", "/assets/client.css").find("(body)")

    def write(self, s, mark):
        s.http("POST", "/api/v3/topics", {"cid": 2, "title": mark, "content": "long enough content"}, timeout=15)

    def has(self, s, mark):
        page = last = 1
        while page <= last:
            a = s.http("GET", f"/api/category/2?page={page}")
            if f'"{mark}"' in a.text:
                return True
            page, last = page + 1, a.json["pagination"]["pageCount"]
        return False
