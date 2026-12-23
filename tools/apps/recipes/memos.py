"""Memos: заметки и вложение."""
import base64
from group import App


class Recipe(App):
    versions = ("26.11.2", "26.11.3")
    services = ("pg",)
    public = True
    health = "/healthz"

    def build(self, b):
        b.unpack(f"https://github.com/usememos/memos/releases/download/{b.v}/memos_{b.v}_linux_amd64.tar.gz")

    def programs(self, v):
        env = {"MEMOS_ADDR": "127.0.0.1", "MEMOS_PORT": "{PORT}", "MEMOS_DATA": "/data", "MEMOS_MODE": "prod", "MEMOS_DRIVER": "sqlite"}
        if v == "p":
            t = self.target
            tls = "sslmode=verify-full&sslrootcert=/etc/stand-ca.pem" if t.public else "sslmode=disable"
            env |= {"MEMOS_DRIVER": "postgres", "MEMOS_DSN": f"postgresql://memos:{self.pw}@{t.host}:5432/memos?{tls}"}
        return {"": dict(command=["/app/memos/memos"], env=env, file_locks=True, memory_mib=256)}

    def setup(self, s):
        s.http("POST", "/api/users", {"username": "root1", "password": s.pw, "role": "ADMIN"}, ok=None)
        a = s.http("POST", "/api/auth/signin", {"passwordCredentials": {"username": "root1", "password": s.pw}}).json
        s.http.headers["Authorization"] = "Bearer " + a["accessToken"]

    def main(self, s):
        a = s.http("POST", "/api/attachments", {"filename": "a.txt", "type": "text/plain", "content": base64.b64encode(b"hello file").decode()}).json
        m = s.http("POST", "/api/memos", {"content": "with #tag", "visibility": "PRIVATE", "attachments": [{"name": a["name"]}]}).json
        assert s.http("GET", f"/file/{a['name']}/a.txt").body == b"hello file"
        s.http("PATCH", f"/api/{m['name']}?updateMask=content", {"name": m["name"], "content": "changed"})
        s.http("GET", "/").find(r"(<html)")

    def write(self, s, mark):
        s.http("POST", "/api/memos", {"content": mark, "visibility": "PRIVATE"}, timeout=10)

    def has(self, s, mark):
        q = "content.contains(%22" + mark + "%22)"
        return bool(s.http("GET", f"/api/memos?filter={q}").json.get("memos"))
