"""Authelia: вход по паролю, сеанс, настройки пользователя (второй способ — в базе)."""
import json, subprocess
from group import App


class Recipe(App):
    versions = ("4.39.27", "4.39.28")
    services = ("pg", "valkey")
    public = True
    health = "/api/health"

    def build(self, b):
        b.unpack(f"https://github.com/authelia/authelia/releases/download/v{b.v}/authelia-v{b.v}-linux-amd64-musl.tar.gz")
        # Хеш считает сборка под glibc: в выпуск идёт сборка под musl, а на сервере служб её загрузчика нет.
        b.unpack(f"https://github.com/authelia/authelia/releases/download/v{b.v}/authelia-v{b.v}-linux-amd64.tar.gz", to="glibc")
        h = subprocess.run([b.tmp / "glibc/authelia", "crypto", "hash", "generate", "argon2", "--password", "stand-user-1", "-m", "8192", "--no-confirm"],
                           capture_output=True, text=True).stdout.split("Digest: ")[-1].strip()
        (b.out / "users.yml").write_text(json.dumps({"users": {"root1": {"displayname": "R", "password": h, "email": "r@apps.test", "groups": ["admins"]}}}))
        (b.out / "config.yml").write_text(json.dumps({
            "access_control": {"default_policy": "deny", "rules": [{"domain": "*.apps.test", "policy": "one_factor"}]},
            "authentication_backend": {"file": {"path": "/app/authelia/users.yml", "watch": False}},
            "notifier": {"filesystem": {"filename": "/data/mail.txt"}}, "totp": {"disable": False},
            "session": {"cookies": [{"domain": "apps.test", "authelia_url": "https://auth.apps.test"}]},
            "ntp": {"disable_startup_check": True}}))

    def programs(self, v):
        t = self.target
        env = {"AUTHELIA_SERVER_ADDRESS": "tcp://127.0.0.1:{PORT}/", "X_AUTHELIA_CONFIG": "/app/authelia/config.yml",
               "AUTHELIA_IDENTITY_VALIDATION_RESET_PASSWORD_JWT_SECRET": self.pw, "AUTHELIA_STORAGE_ENCRYPTION_KEY": self.pw, "AUTHELIA_SESSION_SECRET": self.pw}
        if v == "p":
            env |= {"AUTHELIA_STORAGE_POSTGRES_ADDRESS": f"tcp://{t.host}:5432", "AUTHELIA_STORAGE_POSTGRES_DATABASE": "authelia", "AUTHELIA_STORAGE_POSTGRES_USERNAME": "authelia",
                    "AUTHELIA_STORAGE_POSTGRES_PASSWORD": self.pw, "AUTHELIA_SESSION_REDIS_HOST": t.host, "AUTHELIA_SESSION_REDIS_PORT": str(t.port("valkey")),
                    "AUTHELIA_SESSION_REDIS_PASSWORD": self.pw, "AUTHELIA_SESSION_REDIS_DATABASE_INDEX": str(self.db)}
            if t.public:
                env |= {"AUTHELIA_STORAGE_POSTGRES_TLS_SERVER_NAME": t.host, "AUTHELIA_SESSION_REDIS_TLS_SERVER_NAME": t.host, "AUTHELIA_CERTIFICATES_DIRECTORY": "/etc/stand-ca"}
        else:
            env["AUTHELIA_STORAGE_LOCAL_PATH"] = "/data/a.db"
        return {"": dict(profile="cgo", command=["/app/authelia/authelia"], env=env, file_locks=True, memory_mib=256)}

    def login(self, s):
        from group import Http
        h = Http(s.url, {"X-Forwarded-Proto": "https", "X-Forwarded-Host": "auth.apps.test", "Host": "auth.apps.test"})
        a = h("POST", "/api/firstfactor", {"username": "root1", "password": "stand-user-1", "keepMeLoggedIn": False}, timeout=10)
        # Кука — для домена apps.test, а запрос идёт по адресу: переносится вручную.
        h.headers["Cookie"] = a.headers["Set-Cookie"].split(";")[0]
        return h

    def setup(self, s):
        s.sessions = {}
        self.login(s)

    def main(self, s):
        h = self.login(s)
        assert h("GET", "/api/state").json["data"]["authentication_level"] == 1
        assert h("GET", "/api/user/info").json["data"]["display_name"] == "R"
        h("POST", "/api/user/info/2fa_method", {"method": "webauthn"})
        assert h("GET", "/api/user/info").json["data"]["method"] == "webauthn"
# Проверку для чужого прокси (/api/authz/*) через входную точку не пройти: поля
        # X-Original-* и X-Forwarded-Method она от клиента не пропускает.
        s.http("GET", "/", headers={"X-Forwarded-Proto": "https", "X-Forwarded-Host": "auth.apps.test"}).find(r"(<html|<!DOCTYPE)")

    def write(self, s, mark):
        s.sessions[mark] = self.login(s)

    # Сеансы варианта l живут в памяти: после перезапуска их и не должно быть.
    def has(self, s, mark):
        return s.v == "l" or s.sessions[mark]("GET", "/api/state").json["data"]["authentication_level"] == 1
