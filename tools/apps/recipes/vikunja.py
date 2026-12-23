"""Vikunja: проекты, задачи, вложение; ключи — в Valkey."""
from group import App


class Recipe(App):
    versions = ("2.8.0", "2.9.1")
    services = ("pg", "valkey")
    public = True
    health = "/api/v1/info"
    synced = False  # SQLite: WAL, а драйвер собран с DEFAULT_WAL_SYNCHRONOUS=1
    usual = r"vikunja-p.*(exited with code 1|Job panicked)"  # без базы: сама выходит, её задания пишут о панике

    def build(self, b):
        # Файл выпуска с GitHub сжат UPX: он распаковывает код в память и
        # запускает его, а новый исполняемый код запрещён. В образе — обычный.
        b.image(f"vikunja/vikunja:{b.v}", ("/app/vikunja/vikunja", "vikunja"))

    def programs(self, v):
        env = {"VIKUNJA_SERVICE_INTERFACE": "127.0.0.1:{PORT}", "VIKUNJA_SERVICE_PUBLICURL": self.site + "/", "VIKUNJA_SERVICE_ROOTPATH": "/data",
               "VIKUNJA_SERVICE_SECRET": self.pw, "VIKUNJA_FILES_BASEPATH": "/data/files", "VIKUNJA_DATABASE_PATH": "/data/v.db", "VIKUNJA_LOG_PATH": "/data/log"}
        if v == "p":
            t = self.target
            env |= {"VIKUNJA_DATABASE_TYPE": "postgres", "VIKUNJA_DATABASE_HOST": f"{t.host}:5432", "VIKUNJA_DATABASE_USER": "vikunja", "VIKUNJA_DATABASE_PASSWORD": self.pw,
                    "VIKUNJA_DATABASE_DATABASE": "vikunja", "VIKUNJA_REDIS_ENABLED": "true", "VIKUNJA_REDIS_HOST": f"{t.host}:{t.port('valkey')}",
                    "VIKUNJA_REDIS_PASSWORD": self.pw, "VIKUNJA_REDIS_DB": str(self.db), "VIKUNJA_KEYVALUE_TYPE": "redis"}
            if t.public:
                env |= {"VIKUNJA_DATABASE_SSLMODE": "verify-full", "VIKUNJA_DATABASE_SSLROOTCERT": "/etc/stand-ca.pem",
                        "VIKUNJA_REDIS_ENABLED": "false", "VIKUNJA_KEYVALUE_TYPE": "memory"}  # TLS до Redis Vikunja не умеет
        return {"": dict(profile="cgo", command=["/app/vikunja/vikunja"], env=env, file_locks=True, memory_mib=256)}

    def setup(self, s):
        s.http("POST", "/api/v1/register", {"username": "root1", "email": "r@apps.test", "password": s.pw}, ok=None)
        s.http.headers["Authorization"] = "Bearer " + s.http("POST", "/api/v1/login", {"username": "root1", "password": s.pw, "long_token": True}).json["token"]
        if "project" not in s.memo:
            s.memo["project"] = s.http("PUT", "/api/v1/projects", {"title": "P"}).json["id"]

    def main(self, s):
        t = s.http("PUT", f"/api/v1/projects/{s.memo['project']}/tasks", {"title": "T"}).json["id"]
        s.http("PUT", f"/api/v1/tasks/{t}/attachments", files={"files": ("a.txt", b"hello file", "text/plain")})
        a = s.http("GET", f"/api/v1/tasks/{t}/attachments").json[0]["id"]
        assert s.http("GET", f"/api/v1/tasks/{t}/attachments/{a}").body == b"hello file"
        s.http("POST", f"/api/v1/tasks/{t}", {"title": "T", "done": True})
        s.http("GET", "/").find(r"(<html)")

    def write(self, s, mark):
        s.http("PUT", f"/api/v1/projects/{s.memo['project']}/tasks", {"title": mark}, timeout=10)

    def has(self, s, mark):
        return any(t["title"] == mark for t in s.http("GET", f"/api/v1/tasks?s={mark}").json or [])
