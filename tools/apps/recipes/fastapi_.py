"""FastAPI: серверная часть full-stack-fastapi-template (SQLModel, Alembic, JWT)."""
from _py import PyApp

READY = '''import os, sys
os.chdir(os.environ["APP_DIR"]); sys.path[:0] = [os.environ["APP_DIR"]]
from alembic.config import main
main(argv=["upgrade", "head"])
import app.initial_data
app.initial_data.main()
'''


class Recipe(PyApp):
    public = True
    versions = ("0.11.1", "0.12.0")
    variants = ("p",)

    def build(self, b):
        b.sh("mkdir src")
        b.unpack(f"https://github.com/fastapi/full-stack-fastapi-template/archive/refs/tags/{b.v}.tar.gz", to="src", strip=1)
        b.sh("""cp -r src/backend/. $OUT/; cd $OUT; rm -rf tests; mkdir -p app/frontend/assets; echo "<html>stand</html>" >app/frontend/index.html; python3 -I - <<'P' >r.txt
import tomllib
for d in tomllib.load(open("pyproject.toml", "rb"))["project"]["dependencies"]: print(d)
P""")
        self.pip(b, "-r./r.txt")
        (b.out / "ready.py").write_text(READY)
        self.finish(b)

    def env(self, v):
        e = super().env(v)
        return e | {"PROJECT_NAME": "Stand", "POSTGRES_SERVER": e["DB_HOST"], "POSTGRES_PORT": "5432", "POSTGRES_USER": self.name, "POSTGRES_PASSWORD": self.pw, "POSTGRES_DB": self.name, "DATABASE_URL": f"postgresql+psycopg://{self.name}:{self.pw}@{e['DB_HOST']}:5432/{self.name}",
                    "FIRST_SUPERUSER": "r@example.com", "FIRST_SUPERUSER_PASSWORD": e["ADMIN_PASSWORD"], "ENVIRONMENT": "production", "DOMAIN": "apps.test", "FRONTEND_HOST": self.site, "BACKEND_CORS_ORIGINS": self.site}

    def programs(self, v):
        return {"ready": self.run(v, "{HERE}/ready.py", job=True), "": self.run(v, "{HERE}/serve.py", "app.main:app")}

    def setup(self, s):
        s.http.headers["Authorization"] = "Bearer " + s.http("POST", "/api/v1/login/access-token", form={"username": "r@example.com", "password": s.admin}).json["access_token"]

    def main(self, s):
        assert s.http("GET", "/api/v1/users/me").json["is_superuser"]
        self.write(s, "hello")
        s.http("GET", "/docs").find("(swagger)")

    def write(self, s, mark):
        s.memo[mark] = s.http("POST", "/api/v1/items/", {"title": mark, "description": mark}, timeout=15).json["id"]

    def has(self, s, mark):
        return s.http("GET", "/api/v1/items/" + s.memo[mark], ok=None).status == 200
