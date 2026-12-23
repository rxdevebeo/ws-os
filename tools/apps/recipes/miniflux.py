"""Miniflux: ленты и разделы. Опрашивает ленту с Mailpit-сервера стенда нельзя — берётся своя."""
import base64
from group import App


class Recipe(App):
    versions = ("2.3.5", "2.3.6")
    services = ("pg",)
    variants = ("p",)
    public = True
    health = "/healthcheck"

    def build(self, b):
        b.fetch(f"https://github.com/miniflux/v2/releases/download/{b.v}/miniflux-linux-amd64")
        b.sh("install -m755 miniflux-linux-amd64 $OUT/miniflux")

    def programs(self, v):
        t = self.target
        tls = "sslmode=verify-full sslrootcert=/etc/stand-ca.pem" if t.public else "sslmode=disable"
        env = {"DATABASE_URL": f"host={t.host} port=5432 user=miniflux password={self.pw} dbname=miniflux {tls}", "LISTEN_ADDR": "127.0.0.1:{PORT}",
               "RUN_MIGRATIONS": "1", "CREATE_ADMIN": "1", "ADMIN_USERNAME": "root1", "ADMIN_PASSWORD": self.pw, "BASE_URL": self.site + "/"}
        return {"": dict(command=["/app/miniflux/miniflux"], env=env, memory_mib=128)}

    def setup(self, s):
        s.http.headers["Authorization"] = "Basic " + base64.b64encode(f"root1:{s.pw}".encode()).decode()
        s.http("GET", "/v1/me")

    def main(self, s):
        s.http("GET", "/v1/feeds")
        opml = b'<?xml version="1.0"?><opml version="2.0"><body><outline text="Cat"><outline text="F" xmlUrl="https://example.com/f.xml" type="rss"/></outline></body></opml>'
        s.http("POST", "/v1/import", raw=opml)
        assert s.http("GET", "/v1/feeds").json
        s.http("GET", "/", headers={"Authorization": ""}).find(r"(csrf)")

    def write(self, s, mark):
        s.http("POST", "/v1/categories", {"title": mark}, timeout=10)

    def has(self, s, mark):
        return any(c["title"] == mark for c in s.http("GET", "/v1/categories").json)
