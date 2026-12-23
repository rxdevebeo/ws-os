"""Saleor: магазин через GraphQL; выгрузку готовит рабочий Celery с потоками."""
import time
from _pyimg import ImageApp, celery

STAND = '''import os, sys
key = "/data/rsa.pem"
if sys.argv[1] == "ready" and not os.path.exists(key):
    from cryptography.hazmat.primitives import serialization as s
    from cryptography.hazmat.primitives.asymmetric import rsa
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with open(key + ".new", "wb") as f: f.write(k.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption()))
    os.rename(key + ".new", key)
os.environ["RSA_PRIVATE_KEY"] = open(key).read()
os.environ["DJANGO_SETTINGS_MODULE"] = "saleor.settings"
os.chdir("/app/saleor/site")
mode = sys.argv[1]
if mode == "ready":
    os.makedirs("/data/media", exist_ok=True)
    from django.core.management import execute_from_command_line as run
    run(["manage.py", "migrate", "--noinput"])
    from saleor.account.models import User
    if not User.objects.filter(email="root1@example.com").exists():
        u = User(email="root1@example.com", is_active=True, is_staff=True, is_superuser=True, is_confirmed=True)
        u.set_password(os.environ["ADMIN_PASSWORD"])
        u.save()
elif mode == "web":
    import uvicorn
    uvicorn.run("saleor.asgi:application", host="127.0.0.1", port=int(os.environ["PORT"]), log_level="warning", lifespan="off", ws="none", timeout_graceful_shutdown=10)
else:
    exec(CELERY)
'''


class Recipe(ImageApp):
    versions = ("3.23.55", "3.23.56")
    services = ("pg", "valkey")
    variants = ("p",)
    image = "ghcr.io/saleor/saleor:{V}"
    python = "3.12"
    memory = 1024
    health = "/health/"

    def build(self, b):
        self.take(b, "cp -a /usr/local/lib/python3.12/site-packages $O/lib; cd $O/lib; find . -name '*__mypyc*.so' -size +20M -delete; rm -rf mypy mypyc debugpy memray pip; cd /",
                  "mkdir $O/site; cp -a /app/saleor /app/templates /app/static /app/manage.py /app/pyproject.toml $O/site/; ln -s /data/media $O/site/media; cp -L /usr/lib/x86_64-linux-gnu/libmagic.so.1 $O/_lib/; cp -L /usr/lib/file/magic.mgc $O/_lib/; find $O/site -name tests -type d -prune -exec rm -rf {} +")
        (b.out / "stand.py").write_text("CELERY = " + repr(celery("saleor.celeryconf")) + "\n" + STAND)
        self.finish(b)

    def env(self, v):
        redis = f"redis://:{self.pw}@{self.target.host}:6379/{self.db}"
        return super().env(v) | {"PYTHONPATH": "/app/saleor/site:/app/saleor/lib", "MAGIC": "/app/saleor/_lib/magic.mgc", "DATABASE_URL": f"postgres://saleor:{self.pw}@{self.target.host}:5432/saleor", "CACHE_URL": redis, "CELERY_BROKER_URL": redis,
                                 "ALLOWED_HOSTS": "*", "ALLOWED_CLIENT_HOSTS": "127.0.0.1", "PUBLIC_URL": self.site, "DEFAULT_FROM_EMAIL": "shop@example.com", "SEND_USAGE_TELEMETRY": "False", "DEBUG": "False", "DISABLE_EXPENSIVE_CHECKS": "True"}

    def programs(self, v):
        return {"ready": self.run(v, "{HERE}/stand.py", "ready", job=True), "": self.run(v, "{HERE}/stand.py", "web"), "worker": self.run(v, "{HERE}/stand.py", "worker")}

    def ask(self, s, query, timeout=30, **variables):
        a = s.http("POST", "/graphql/", {"query": query, "variables": variables}, timeout=timeout).json
        assert "errors" not in a, str(a["errors"])[:400]
        for x in a["data"].values():
            assert not (isinstance(x, dict) and x.get("errors")), x["errors"]
        return a["data"]

    # Ключ пользователя живёт пять минут, продлевать нечем: сеанс — заново.
    def setup(self, s):
        s.http.headers.pop("Authorization", None)
        r = self.ask(s, "mutation($p:String!){tokenCreate(email:\"root1@example.com\",password:$p){token errors{message}}}", p=s.admin)
        s.http.headers["Authorization"] = "Bearer " + r["tokenCreate"]["token"]
        if not s.memo.get("app"):
            # Приложение (служебная учётная запись) получает постоянный ключ.
            s.memo["app"] = self.ask(s, "mutation{appCreate(input:{name:\"stand\",permissions:[MANAGE_PRODUCTS]}){authToken errors{message}}}")["appCreate"]["authToken"]
        s.http.headers["Authorization"] = "Bearer " + s.memo["app"]

    def main(self, s):
        self.write(s, "hello")
        assert self.has(s, "hello")
        x = self.ask(s, "mutation{exportProducts(input:{scope:ALL,fileType:CSV,exportInfo:{fields:[NAME]}}){exportFile{id status} errors{message}}}")["exportProducts"]["exportFile"]["id"]
        for _ in range(120):
            state = self.ask(s, "query($i:ID!){exportFile(id:$i){status url message}}", i=x)["exportFile"]
            if state["status"] != "PENDING":
                assert state["status"] == "SUCCESS", state
                return
            time.sleep(0.5)
        raise AssertionError("выгрузка не готова")

    def write(self, s, mark):
        self.ask(s, "mutation($n:String!){categoryCreate(input:{name:$n}){category{id} errors{message}}}", timeout=20, n=mark)

    def has(self, s, mark):
        return any(e["node"]["name"] == mark for e in self.ask(s, "query($n:[String!]){categories(first:5,filter:{slugs:$n}){edges{node{name}}}}", n=[mark])["categories"]["edges"])
