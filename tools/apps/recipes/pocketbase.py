"""PocketBase: коллекция, записи, файл, панель."""
from group import App


class Recipe(App):
    versions = ("0.40.5", "0.40.6")
    variants = ("l",)
    health = "/api/health"

    def build(self, b):
        b.unpack(f"https://github.com/pocketbase/pocketbase/releases/download/v{b.v}/pocketbase_{b.v}_linux_amd64.zip")

    def programs(self, v):
        run = ["/app/pocketbase/pocketbase", "--dir=/data/pb", "--automigrate=false"]
        return {"admin": dict(job=True, command=run + ["superuser", "upsert", "root@apps.test", self.pw], file_locks=True),
                "": dict(command=run + ["serve", "--http=127.0.0.1:{PORT}"], file_locks=True, memory_mib=256)}

    def setup(self, s):
        a = s.http("POST", "/api/collections/_superusers/auth-with-password", {"identity": "root@apps.test", "password": s.pw})
        s.http.headers["Authorization"] = a.json["token"]
        s.http("POST", "/api/collections", {"name": "notes", "type": "base", "fields": [
            {"name": "title", "type": "text"}, {"name": "file", "type": "file", "maxSelect": 1, "maxSize": 5000000}]}, ok=None)

    def main(self, s):
        r = s.http("POST", "/api/collections/notes/records", form={"title": "x"}, files={"file": ("a.txt", b"hello file", "text/plain")}).json
        assert s.http("GET", f"/api/files/notes/{r['id']}/{r['file']}").body == b"hello file"
        s.http("PATCH", f"/api/collections/notes/records/{r['id']}", {"title": "y"})
        s.http("GET", "/_/").find(r"(<html)")
        s.http("POST", "/api/backups", {"name": "b" + s.memo.setdefault("n", "1") + ".zip"}, ok=(204, 400))

    def write(self, s, mark):
        a = s.http("POST", "/api/collections/notes/records", {"title": mark}, ok=None, timeout=10)
        if a.status == 403:  # задание при старте заново ставит пароль, и прежний токен недействителен
            self.setup(s)
        if a.status != 200:
            raise AssertionError(f"{a.status} {a.text[:80]}")

    def has(self, s, mark):
        return s.http("GET", f"/api/collections/notes/records?filter=(title='{mark}')").json["totalItems"] == 1
