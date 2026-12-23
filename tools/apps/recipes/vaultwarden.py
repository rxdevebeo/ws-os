"""Vaultwarden: учётная запись, запись хранилища, веб-панель. Статический файл musl."""
import base64, hashlib
from group import App


class Recipe(App):
    versions = ("1.37.5", "1.38.0")
    services = ("pg",)
    health = "/alive"
    synced = False  # SQLite: PRAGMA synchronous = NORMAL

    def build(self, b):
        b.image(f"vaultwarden/server:{b.v}-alpine", ("/vaultwarden", "vaultwarden"), ("/web-vault/.", "web/"))
        b.sh("find $OUT/web -name '*.map' -delete")

    def programs(self, v):
        url = "sqlite:///data/vw.db" if v == "l" else f"postgresql://vaultwarden:{self.pw}@{self.target.host}:5432/vaultwarden"
        env = {"ROCKET_ADDRESS": "127.0.0.1", "ROCKET_PORT": "{PORT}", "DATA_FOLDER": "/data", "DATABASE_URL": url, "DOMAIN": self.site, "WEB_VAULT_FOLDER": "/app/vaultwarden/web",
               "SIGNUPS_ALLOWED": "true", "TMP_FOLDER": "/data/tmp"}
        return {"": dict(profile="native", command=["/app/vaultwarden/vaultwarden"], env=env, file_locks=True, memory_mib=256)}

    def setup(self, s):
        # Сервер хранит то, что зашифровал клиент: содержимое ключей ему всё равно.
        b64 = lambda x: base64.b64encode(hashlib.sha256((s.pw + x).encode()).digest()).decode()
        part, h = f"2.{b64('i')[:22]}==|{b64('c')}|{b64('m')}", b64("h")
        s.http.headers["Bitwarden-Client-Version"] = "2026.11.0"
        # Без почты ответ — сама метка подтверждения.
        token = s.http("POST", "/identity/accounts/register/send-verification-email", {"email": "root@apps.test", "name": "root"}, ok=None)
        s.http("POST", "/identity/accounts/register/finish", {"emailVerificationToken": token.text.strip().strip('"'), "email": "root@apps.test", "name": "root", "masterPasswordHash": h, "masterPasswordHint": None, "key": part, "kdf": 0, "kdfIterations": 600000,
                                                          "keys": {"publicKey": b64("p"), "encryptedPrivateKey": part}}, ok=None)
        login = {"grant_type": "password", "username": "root@apps.test", "password": h, "scope": "api offline_access", "client_id": "web", "device_type": "9",
                 "device_identifier": "5a1f1f6e-0c1b-4f0c-9d6e-000000000001", "device_name": "stand"}
        s.http.headers["Authorization"] = "Bearer " + s.http("POST", "/identity/connect/token", form=login).json["access_token"]
        s.memo["user"] = s.http("GET", "/api/accounts/profile").json["id"]

    def main(self, s):
        self.write(s, "hello")
        assert self.has(s, "hello")
        s.http("GET", "/").find("(<html|<!doctype html|<!DOCTYPE html)")

    def write(self, s, mark):
        s.http("POST", "/api/ciphers", {"type": 2, "encryptedFor": s.memo["user"], "name": mark, "notes": None, "secureNote": {"type": 0}, "favorite": False, "folderId": None, "organizationId": None}, timeout=15)

    def has(self, s, mark):
        return any(c["name"] == mark for c in s.http("GET", "/api/ciphers").json["data"])
