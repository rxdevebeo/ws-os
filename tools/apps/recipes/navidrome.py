"""Navidrome: вход, плейлисты, разбор музыки. Перекодирование — ffmpeg, его нет."""
from group import App


class Recipe(App):
    versions = ("0.64.2", "0.65.0")
    variants = ("l",)
    health = "/ping"

    def build(self, b):
        b.unpack(f"https://github.com/navidrome/navidrome/releases/download/v{b.v}/navidrome_{b.v}_linux_amd64.tar.gz")
        # Секунда звука WAV с тегами не нужна: проверяется разбор папки.
        b.sh("""mkdir -p $OUT/music/Artist/Album; python3 - <<'P'
import os, wave
w = wave.open(os.environ["OUT"] + "/music/Artist/Album/01 Song.wav", "wb"); w.setnchannels(1); w.setsampwidth(2); w.setframerate(8000); w.writeframes(bytes(16000)); w.close()
P""")

    def programs(self, v):
        env = {"ND_DATAFOLDER": "/data", "ND_CACHEFOLDER": "/data/cache", "ND_MUSICFOLDER": "/app/navidrome/music", "ND_ADDRESS": "127.0.0.1", "ND_PORT": "{PORT}",
               "ND_ENABLEINSIGHTSCOLLECTOR": "false", "ND_ENABLEEXTERNALSERVICES": "false",
               # Иначе разбор папки — отдельный процесс, а их нет.
               "ND_DEVEXTERNALSCANNER": "false", "ND_SCANNER_WATCHERWAIT": "0", "ND_SCANNER_SCANONSTARTUP": "true"}
        return {"": dict(profile="cgo", command=["/app/navidrome/navidrome"], env=env, file_locks=True, memory_mib=384)}

    def setup(self, s):
        s.http("POST", "/auth/createAdmin", {"username": "root1", "password": s.pw}, ok=None)
        a = s.http("POST", "/auth/login", {"username": "root1", "password": s.pw}).json
        s.http.headers["X-ND-Authorization"] = "Bearer " + a["token"]

    def main(self, s):
        import time
        for _ in range(30):
            songs = s.http("GET", "/api/song").json
            if songs:
                break
            time.sleep(1)
        assert songs, "музыка не разобрана"
        got = s.http("GET", f"/rest/stream?u=root1&p={s.pw}&v=1.16.1&c=t&format=raw&id={songs[0]['id']}").body
        assert got[:4] == b"RIFF", got[:80]
        s.http("GET", "/app/").find(r"(<html)")

    def write(self, s, mark):
        s.http("POST", "/api/playlist", {"name": mark}, timeout=10)

    def has(self, s, mark):
        return any(p["name"] == mark for p in s.http("GET", f"/api/playlist?_start=0&_end=5000&q={mark}").json)
