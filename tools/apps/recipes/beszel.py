"""Beszel: только сервер наблюдения; агент читает чужую машину и на WS-OS не нужен."""
from group import App


class Recipe(App):
    versions = ("0.21.1", "0.21.2")
    variants = ("l",)
    health = "/api/health"
    # Сервер сам звонит на добавленные машины; в сценарии их нет.
    usual = r"127\.0\.0\.2"

    def build(self, b):
        b.unpack(f"https://github.com/henrygd/beszel/releases/download/v{b.v}/beszel_linux_amd64.tar.gz")

    def programs(self, v):
        return {"": dict(command=["/app/beszel/beszel", "serve", "--http", "127.0.0.1:{PORT}", "--dir", "/data/b"],
                         env={"USER_EMAIL": "root@apps.test", "USER_PASSWORD": self.pw, "APP_URL": self.site}, file_locks=True, memory_mib=256)}

    def setup(self, s):
        a = s.http("POST", "/api/collections/users/auth-with-password", {"identity": "root@apps.test", "password": s.pw}).json
        s.http.headers["Authorization"], s.user = a["token"], a["record"]["id"]

    def main(self, s):
        s.http("GET", "/").find(r"(<html|<!doctype html)")
        self.write(s, "main1")
        assert self.has(s, "main1")

    def write(self, s, mark):
        s.http("POST", "/api/collections/systems/records", {"name": mark, "host": "127.0.0.2", "port": "45876", "users": [s.user], "status": "paused"}, timeout=10)

    def has(self, s, mark):
        return s.http("GET", f"/api/collections/systems/records?filter=(name='{mark}')").json["totalItems"] >= 1
