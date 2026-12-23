"""Mealie: рецепты через API."""
from _py import PyApp


class Recipe(PyApp):
    public = True
    versions = ("3.32.0", "3.33.0")
    memory = 768
    names = 20000

    def build(self, b):
        b.image(f"ghcr.io/mealie-recipes/mealie:v{b.v}", ("/opt/mealie/lib/python3.14/site-packages", "lib"), ("/nltk_data", "nltk_data"),
                *[(f"/usr/lib/x86_64-linux-gnu/{n}", f"so/{n}") for n in ("libldap.so.2", "liblber.so.2", "libsasl2.so.2")])
        self.finish(b)

    def env(self, v):
        e = super().env(v)
        e |= {"PRODUCTION": "true", "LD_LIBRARY_PATH": "/app/mealie/so", "API_PORT": "{PORT}", "API_HOST": "127.0.0.1", "BASE_URL": self.site, "DATA_DIR": "/data", "NLTK_DATA": "/app/mealie/nltk_data", "DEFAULT_PASSWORD": self.pw, "ALLOW_SIGNUP": "false", "TZ": "UTC"}
        if v == "p":
            e |= {"DB_ENGINE": "postgres", "POSTGRES_USER": self.name, "POSTGRES_PASSWORD": self.pw, "POSTGRES_SERVER": e["DB_HOST"], "POSTGRES_PORT": "5432", "POSTGRES_DB": self.name}
        return e

    def programs(self, v):
        return {"": self.run(v, "-m", "mealie.main", data_files=self.names)}

    def setup(self, s):
        s.http.headers.pop("Authorization", None)
        s.http.headers["Authorization"] = "Bearer " + s.http("POST", "/api/auth/token", form={"username": "changeme@example.com", "password": "MyPassword"}, timeout=60).json["access_token"]

    def main(self, s):
        s.http("GET", "/").find("(<html|<!DOCTYPE)")
        self.write(s, "hello")

    def write(self, s, mark):
        s.http("POST", "/api/recipes", {"name": mark}, timeout=15)

    def has(self, s, mark):
        return s.http("GET", "/api/recipes/" + mark, ok=None).status == 200
