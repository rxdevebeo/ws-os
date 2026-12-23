"""Gitea: без программы git не запускается — проверка записывает, чем кончается."""
from group import App


class Recipe(App):
    versions = ("28.4.0", "28.5.0")
    variants = ("l",)
    health = "/api/healthz"

    def build(self, b):
        b.fetch(f"https://github.com/go-gitea/gitea/releases/download/v{b.v}/gitea-{b.v}-linux-amd64")
        b.sh("install -m755 gitea-$V-linux-amd64 $OUT/gitea")
        # Переменные GITEA__* читает только образ Docker, поэтому — файл. Без первого
        # ключа программа выходит: считает себя запущенной от root.
        (b.out / "app.ini").write_text("I_AM_BEING_UNSAFE_RUNNING_AS_ROOT = true\nRUN_USER = root\n[server]\nHTTP_ADDR = 127.0.0.1\nDISABLE_SSH = true\n"
                                       "[database]\nDB_TYPE = sqlite3\n[security]\nINSTALL_LOCK = true\nSECRET_KEY = stand\nINTERNAL_TOKEN = stand\n[oauth2]\nJWT_SECRET = " + "A" * 43 + "\n")

    def programs(self, v):
        env = {"GITEA_WORK_DIR": "/data", "USER": "root"}
        return {"": dict(command=["/app/gitea/gitea", "web", "--config", "/app/gitea/app.ini", "--port", "{PORT}"], env=env, file_locks=True, memory_mib=512)}

    def setup(self, s):
        s.http("GET", "/api/v1/version")

    def main(self, s):
        s.http("GET", "/").find(r"(<html)")

    def write(self, s, mark):
        s.http("GET", "/api/v1/version")

    def has(self, s, mark):
        return True
