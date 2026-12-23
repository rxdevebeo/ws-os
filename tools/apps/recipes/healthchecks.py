"""Healthchecks: проверки через API; отправка уведомлений — отдельная программа."""
from _py import PyApp

READY = '''import os, sys
os.environ["DJANGO_SETTINGS_MODULE"] = "hc.settings"
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__))]
from django.core.management import execute_from_command_line
execute_from_command_line(["manage.py", "migrate", "--noinput"])
from django.contrib.auth.models import User
from hc.accounts.models import Profile, Project
if not User.objects.filter(username="root1").exists():
    u = User.objects.create_superuser("root1", "r@apps.test", os.environ["ADMIN_PASSWORD"])
    p = Profile.objects.for_user(u); p.check_limit = 1000000; p.save()
    Project.objects.create(owner=u, name="Stand", api_key=(os.environ["SECRET_KEY"] * 2)[:32], badge_key="stand")
'''
# TLS к PostgreSQL берётся из PGSSLMODE; mysqlclient — расширение на C, здесь его заменяет PyMySQL.
ASGI = "import pymysql\npymysql.version_info = (2, 2, 7, 'final', 0)\npymysql.install_as_MySQLdb()\nimport os\nos.environ.setdefault('DJANGO_SETTINGS_MODULE', 'hc.settings')\nfrom django.core.wsgi import get_wsgi_application\napplication = get_wsgi_application()\n"


class Recipe(PyApp):
    versions = ("5.0.3", "5.1")
    public = True
    # При обрыве базы рассылка завершается сама и ждёт, что её запустят снова.
    usual = r"healthchecks-.-alerts(\[\d+\])?: exited with code 1\b"

    def build(self, b):
        b.unpack(f"https://github.com/healthchecks/healthchecks/archive/refs/tags/v{b.v}.tar.gz", strip=1)
        b.sh("""cd $OUT; grep -viE '^(uwsgi|mysqlclient|pycurl|minicurl|psycopg)' requirements.txt >r.txt; echo 'psycopg[binary]' >>r.txt; echo pymysql >>r.txt; echo uvicorn==0.58.0 >>r.txt; grep -iE '^(pycurl|minicurl)' requirements.txt >>r.txt || true""")
        self.pip(b, "-rr.txt".replace("-rr", "-r./r"), extra="DEBUG=False SECRET_KEY=x python manage.py collectstatic --noinput && DEBUG=False SECRET_KEY=x python manage.py compress")
        (b.out / "ready.py").write_text(READY)
        (b.out / "stand_wsgi.py").write_text(ASGI)
        self.finish(b)

    def env(self, v):
        e = super().env(v) | {"DEBUG": "False", "ALLOWED_HOSTS": "*", "SITE_ROOT": self.site, "REGISTRATION_OPEN": "False"}
        if v == "p":
            return e | {"DB": "postgres", "DB_SSLMODE": e.get("PGSSLMODE", "prefer"), "DB_CONN_MAX_AGE": "60"}
        return e | {"DB_NAME": "/data/hc.sqlite"}

    def programs(self, v):
        return {"ready": self.run(v, "{HERE}/ready.py", job=True), "": self.run(v, "{HERE}/serve.py", "stand_wsgi:application", "wsgi"),
                "alerts": self.run(v, "{HERE}/manage.py", "sendalerts", "--skip-checks", memory_mib=256)}

    def setup(self, s):
        s.http.headers["X-Api-Key"] = (s.pw * 2)[:32]

    def main(self, s):
        s.http("GET", "/").find("(<html)")
        a = s.http("POST", "/api/v3/checks/", {"name": "hello", "tags": "hello", "timeout": 60, "grace": 60}).json
        s.http("GET", "/ping/" + a["ping_url"].rsplit("/", 1)[1])
        # Проверок с этим именем столько, сколько было проходов: нужна своя.
        assert next(c for c in s.http("GET", "/api/v3/checks/?tag=hello").json["checks"] if c["ping_url"] == a["ping_url"])["status"] == "up"

    def write(self, s, mark):
        s.http("POST", "/api/v3/checks/", {"name": mark, "tags": mark}, timeout=15)

    def has(self, s, mark):
        return len(s.http("GET", "/api/v3/checks/?tag=" + mark).json["checks"]) == 1
