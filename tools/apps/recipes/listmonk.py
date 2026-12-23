"""listmonk: списки, подписчики, письмо через SMTP стенда."""
from group import App


class Recipe(App):
    versions = ("6.1.0", "6.2.0")
    services = ("pg", "smtp")
    variants = ("p",)
    public = True
    health = "/health"

    def build(self, b):
        b.unpack(f"https://github.com/knadh/listmonk/releases/download/v{b.v}/listmonk_{b.v}_linux_amd64.tar.gz")

    def programs(self, v):
        t = self.target
        env = {"LISTMONK_app__address": "127.0.0.1:{PORT}", "LISTMONK_db__host": t.host, "LISTMONK_db__port": "5432", "LISTMONK_db__user": "listmonk",
               "LISTMONK_db__password": self.pw, "LISTMONK_db__database": "listmonk", "LISTMONK_db__ssl_mode": "verify-full" if t.public else "disable",
               "LISTMONK_db__max_open": "10", "LISTMONK_db__max_idle": "5", "LISTMONK_db__max_lifetime": "300s",
               "LISTMONK_ADMIN_USER": "root1", "LISTMONK_ADMIN_PASSWORD": self.pw}
        if t.public:
            env["LISTMONK_db__params"] = "sslrootcert=/etc/stand-ca.pem"
        run = ["/app/listmonk/listmonk", "--config", ""]
        rule = [t.rule("pg")] + (["dns"] if t.public else [])
        return {"install": dict(job=True, command=run + ["--install", "--idempotent", "--yes"], env=env, outbound=rule),
                "upgrade": dict(job=True, command=run + ["--upgrade", "--yes"], env=env, outbound=rule),
                "": dict(command=run, env=env, memory_mib=192)}

    def setup(self, s):
        page = s.http("GET", "/admin/login")
        nonce = page.find(r'name="nonce" value="([^"]*)"')
        s.http("POST", "/admin/login", form={"username": "root1", "password": s.pw, "nonce": nonce, "next": "/admin"})
        s.http("GET", "/api/lists")

    def main(self, s):
        l = s.http("POST", "/api/lists", {"name": "L", "type": "public", "optin": "single"}).json["data"]["id"]
        s.http("POST", "/api/subscribers", {"email": "a%d@apps.test" % l, "name": "A", "status": "enabled", "lists": [l]})
        cfg = s.http("GET", "/api/settings").json["data"]
        smtp = cfg["smtp"][0] | {"enabled": True, "host": "10.78.1.20", "port": 1025, "auth_protocol": "none", "tls_type": "none", "username": "", "password": ""}
        s.http("POST", "/api/settings/smtp/test", smtp | {"email": "a@apps.test"})

    def write(self, s, mark):
        s.http("POST", "/api/lists", {"name": mark, "type": "private", "optin": "single"}, timeout=10)

    def has(self, s, mark):
        return s.http("GET", f"/api/lists?query={mark}").json["data"]["total"] >= 1
