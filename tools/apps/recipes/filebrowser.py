"""File Browser: загрузка и чтение файлов."""
from group import App


class Recipe(App):
    versions = ("2.63.22", "2.63.23")
    variants = ("l",)
    alone = True  # BoltDB открывает файл один процесс
    health = "/health"

    def build(self, b):
        b.unpack(f"https://github.com/filebrowser/filebrowser/releases/download/v{b.v}/linux-amd64-filebrowser.tar.gz")

    def programs(self, v):
        env = {"FB_DATABASE": "/data/fb.db", "FB_ROOT": "/data", "FB_ADDRESS": "127.0.0.1", "FB_PORT": "{PORT}", "FB_USERNAME": "root1",
               # bcrypt пароля стенда: сервис принимает только хеш.
               "FB_PASSWORD": self.hash(), "FB_CACHEDIR": "/data/cache"}
        return {"": dict(command=["/app/filebrowser/filebrowser"], env=env, file_locks=True, memory_mib=256)}

    def hash(self):
        import subprocess
        binary = f"/srv/apps/files/filebrowser/{self.versions[1]}/filebrowser"
        return subprocess.run([binary, "hash", self.pw], capture_output=True, text=True, check=True, cwd="/tmp").stdout.strip()

    def setup(self, s):
        s.http.headers["X-Auth"] = s.http("POST", "/api/login", {"username": "root1", "password": s.pw}).text

    def main(self, s):
        s.http("POST", "/api/resources/dir/", raw=b"", ok=(200, 409))
        s.http("POST", "/api/resources/dir/big.bin?override=true", raw=b"x" * 3_000_000)
        assert len(s.http("GET", "/api/raw/dir/big.bin").body) == 3_000_000
        s.http("DELETE", "/api/resources/dir/big.bin")

    def write(self, s, mark):
        s.http("POST", f"/api/resources/{mark}.txt", raw=mark.encode(), timeout=10)

    def has(self, s, mark):
        return s.http("GET", f"/api/raw/{mark}.txt", ok=None).text == mark
