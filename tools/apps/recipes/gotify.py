"""Gotify: приложение, сообщения."""
import base64
from group import App


class Recipe(App):
    versions = ("3.1.1", "3.2.0")
    services = ("pg",)
    public = True
    health = "/health"
    synced = "last"  # SQLite с журналом DELETE

    def build(self, b):
        b.unpack(f"https://github.com/gotify/server/releases/download/v{b.v}/gotify-linux-amd64.zip")
        b.sh("mv $OUT/gotify-linux-amd64 $OUT/gotify; chmod 755 $OUT/gotify; mkdir -p $OUT/data")

    def programs(self, v):
        env = {"GOTIFY_SERVER_LISTENADDR": "127.0.0.1", "GOTIFY_SERVER_PORT": "{PORT}", "GOTIFY_DEFAULTUSER_PASS": self.pw, "GOTIFY_DATABASE_DIALECT": "sqlite3",
               "GOTIFY_DATABASE_CONNECTION": "/data/gotify.db", "GOTIFY_UPLOADEDIMAGESDIR": "/data/images", "GOTIFY_PLUGINSDIR": ""}
        if v == "p":
            t = self.target
            tls = "sslmode=verify-full sslrootcert=/etc/stand-ca.pem" if t.public else "sslmode=disable"
            env |= {"GOTIFY_DATABASE_DIALECT": "postgres", "GOTIFY_DATABASE_CONNECTION": f"host={t.host} port=5432 user=gotify dbname=gotify password={self.pw} {tls}"}
        return {"": dict(profile="cgo", command=["/app/gotify/gotify"], env=env, file_locks=True, memory_mib=128)}

    def setup(self, s):
        s.http.headers["Authorization"] = "Basic " + base64.b64encode(f"admin:{s.pw}".encode()).decode()
        if "app" not in s.memo:
            a = s.http("POST", "/application", {"name": "A"}).json
            s.memo |= {"app": a["id"], "token": a["token"]}

    def main(self, s):
        png = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==")
        s.http("POST", f"/application/{s.memo['app']}/image", files={"file": ("a.png", png, "image/png")})
        s.http("GET", "/").find(r"(<html|<!doctype)")

    def write(self, s, mark):
        s.http("POST", f"/message?token={s.memo['token']}", {"title": "t", "message": mark}, timeout=10)

    def has(self, s, mark):
        if getattr(s, "seen_for", None) is not s.confirmed or mark not in s.seen:
            s.seen_for, s.seen, since = s.confirmed, set(), 0
            while True:
                r = s.http("GET", f"/application/{s.memo['app']}/message?limit=200" + (f"&since={since}" if since else "")).json
                s.seen |= {m["message"] for m in r["messages"]}
                since = r["paging"].get("since", 0)
                if not since or len(s.seen) > 3000:
                    break
        return mark in s.seen
