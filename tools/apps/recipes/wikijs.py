"""Wiki.js 2: установка, страница, поиск."""
import json
from _node import NodeApp

NEW = """mutation ($p: String!, $t: String!) { pages { create(content: "# text", description: "", editor: "markdown", isPublished: true, isPrivate: false, locale: "en", path: $p, tags: [], title: $t) { responseResult { succeeded message } } } }"""


class Recipe(NodeApp):
    versions = ("2.5.314", "2.5.315")
    services = ("pg",)
    entry = "server"

    def build(self, b):
        b.image(f"requarks/wiki:{b.v}", ("/wiki/.", "./"))
        self.launcher(b)
        (b.out / "config.yml").write_text("port: $(PORT)\nbindIP: 127.0.0.1\noffline: true\ndataPath: /data/files\nlogLevel: info\n"
                                          "db:\n  type: $(DB_TYPE)\n  host: '$(DB_HOST)'\n  port: 5432\n  user: wikijs\n  pass: '$(DB_PASS)'\n  db: wikijs\n  storage: /data/wiki.db\n")

    def programs(self, v):
        return {"": self.run({"DB_TYPE": "sqlite" if v == "l" else "postgres", "DB_HOST": self.target.host, "DB_PASS": self.pw}, seal_keep=["listen"])}  # после установки открывает порт заново

    def ql(self, s, query, timeout=20, **variables):
        a = s.http("POST", "/graphql", {"query": query, "variables": variables}, timeout=timeout).json
        assert not a.get("errors"), str(a)[:300]
        return a["data"]

    def setup(self, s):
        import time
        if "Wiki.js Setup" in s.http("GET", "/", ok=None).text:
            a = s.http("POST", "/finalize", {"adminEmail": "root@example.com", "adminPassword": s.pw, "adminPasswordConfirm": s.pw, "siteUrl": s.http.base, "telemetry": False}, timeout=60).json
            assert a["ok"], str(a)
            time.sleep(8)
        for n in range(20):
            try:
                a = self.ql(s, 'mutation ($p: String!) { authentication { login(username: "root@example.com", password: $p, strategy: "local") { responseResult { succeeded message } jwt } } }', p=s.pw)
                break
            except Exception:
                if n == 19:
                    raise
                time.sleep(2)
        s.http.headers["Authorization"] = "Bearer " + a["authentication"]["login"]["jwt"]
        # Проверка токенов включается позже входа по паролю.
        for n in range(20):
            if "Unknown authentication strategy" not in s.http("POST", "/graphql", {"query": "{ pages { list(limit: 1) { path } } }"}, ok=None).text:
                break
            time.sleep(2)

    def main(self, s):
        self.write(s, "hello")
        s.http("GET", "/en/hello").find("(hello)")
        assert self.has(s, "hello")

    def write(self, s, mark):
        a = self.ql(s, NEW, timeout=30, p=mark.lower(), t=mark)["pages"]["create"]["responseResult"]
        assert a["succeeded"] or "already" in a["message"], a["message"]

    def has(self, s, mark):
        return any(p["path"] == mark.lower() for p in self.ql(s, "{ pages { list(limit: 5000) { path } } }")["pages"]["list"])
