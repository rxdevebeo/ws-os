"""Pocket ID: провайдер OIDC с ключами доступа; здесь — через API с постоянным ключом."""
from group import App


class Recipe(App):
    versions = ("3.2.0", "3.3.0")
    services = ("pg",)
    public = True
    health = "/healthz"
    alone = True
    # После сброса метка прежнего процесса живёт в базе ещё минуту, и он выходит,
    # пока она не истечёт.
    usual = r"exited with code 1\b|crash loop"

    def build(self, b):
        name = b.fetch(f"https://github.com/pocket-id/pocket-id/releases/download/v{b.v}/pocket-id_linux_amd64")
        b.sh(f"install -m755 {name} $OUT/pocket-id")

    def programs(self, v):
        t = self.target
        env = {"APP_URL": f"http://pocketid.apps.test:{self.port}", "ENCRYPTION_KEY": self.pw, "STATIC_API_KEY": self.pw, "HOST": "127.0.0.1", "PORT": "{PORT}", "CLUSTER_PORT": str(self.port + 1), "ANALYTICS_DISABLED": "true",
               "UPLOAD_PATH": "/data/uploads", "CACHE_PATH": "/tmp/cache", "GEOLITE_DB_PATH": "/data/geo.mmdb", "DB_CONNECTION_STRING": "/data"}
        if v == "p":
            tls = "verify-full&sslrootcert=/etc/stand-ca.pem" if t.public else "disable"
            env["DB_CONNECTION_STRING"] = f"postgres://pocketid:{self.pw}@{t.host}:5432/pocketid?sslmode={tls}"
        return {"": dict(command=["/app/pocketid/pocket-id"], env=env, file_locks=True, memory_mib=256)}

    def setup(self, s):
        s.http.headers["X-API-Key"] = s.pw

    def main(self, s):
        assert s.http("GET", "/.well-known/openid-configuration").json["issuer"]
        assert s.http("GET", "/.well-known/jwks.json").json["keys"]
        s.http("POST", "/api/admin/clients", {"name": "client1", "callbackURLs": ["https://a.test/cb"], "logoutCallbackURLs": [], "isPublic": False, "pkceEnabled": True})
        assert s.http("GET", "/api/admin/clients").json["data"]
        s.http("GET", "/login").find(r"(<html|<!doctype html)")

    def write(self, s, mark):
        # Без базы он отвечает и пустым 200, ничего не записав.
        s.http("POST", "/api/admin/users", {"username": mark, "email": f"{mark}@apps.test", "firstName": mark, "lastName": "x", "displayName": mark, "isAdmin": False, "disabled": False}, ok=(201,), timeout=10)

    def has(self, s, mark):
        return any(u["username"] == mark for u in s.http("GET", f"/api/admin/users?search={mark}").json["data"])
