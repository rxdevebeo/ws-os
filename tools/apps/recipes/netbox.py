"""NetBox: площадки через REST; задания RQ выполняет отдельная программа без fork."""
import time
from _py import PyApp
from _pyimg import COOKIES

CONF = '''import os
E = os.environ
ALLOWED_HOSTS = ["*"]
CSRF_TRUSTED_ORIGINS = [E["SITE_URL"]]
DATABASES = {"default": {"NAME": E["DB_NAME"], "USER": E["DB_USER"], "PASSWORD": E["DB_PASSWORD"], "HOST": E["DB_HOST"], "PORT": E["DB_PORT"], "CONN_MAX_AGE": 60, "CONN_HEALTH_CHECKS": True, "OPTIONS": {"connect_timeout": 5}}} if E.get("DB_HOST") else {"default": {"NAME": "x"}}
_r = {"HOST": E.get("REDIS_HOST", "127.0.0.1"), "PORT": 6379, "USERNAME": "", "PASSWORD": E.get("REDIS_PASSWORD", ""), "SSL": False, "DATABASE": int(E.get("REDIS_DB", "0"))}
REDIS = {"tasks": _r, "caching": _r}
SECRET_KEY = (E["SECRET_KEY"] * 3)[:64]
API_TOKEN_PEPPERS = {1: (E["SECRET_KEY"][::-1] * 3)[:64]}
MEDIA_ROOT, REPORTS_ROOT, SCRIPTS_ROOT = "/data/media", "/data/reports", "/data/scripts"
CENSUS_REPORTING_ENABLED, RELEASE_CHECK_URL, METRICS_ENABLED = False, None, False
LOGIN_PERSISTENCE = True
'''
READY = '''import os, sys
os.environ["DJANGO_SETTINGS_MODULE"] = "netbox.settings"
for d in ("media", "reports", "scripts"): os.makedirs("/data/" + d, exist_ok=True)
from django.core.management import execute_from_command_line as run
run(["netbox", "migrate", "--noinput"])
from users.models import User
User.objects.filter(username="root1").exists() or User.objects.create_superuser("root1", "r@example.com", os.environ["ADMIN_PASSWORD"])
'''
# Рабочий из rqworker запускает задания через fork, планировщик — отдельным
# процессом: здесь то и другое — в этом же процессе, планировщик — потоком.
WORKER = '''import os, threading, time
os.environ["DJANGO_SETTINGS_MODULE"] = "netbox.settings"
import django
django.setup()
import django_rq
from netbox.registry import registry
from rq import SimpleWorker
from rq.scheduler import RQScheduler
from rq.timeouts import TimerDeathPenalty
names = ("high", "default", "low")
class Worker(SimpleWorker):
    death_penalty_class = TimerDeathPenalty
def plan():
    while True:
        try:
            s = RQScheduler(names, django_rq.get_connection("default"), interval=5)
            while True:
                if len(s.acquired_locks) < len(names): s.acquire_locks()
                s.enqueue_scheduled_jobs(); s.heartbeat(); time.sleep(5)
        except Exception as e:
            print("планировщик:", e, flush=True); time.sleep(2)
threading.Thread(target=plan, daemon=True).start()
while True:
    try:
        for job, kwargs in registry["system_jobs"].items(): job.enqueue_once(**kwargs)
        Worker([django_rq.get_queue(n) for n in names], connection=django_rq.get_connection("default"), maintenance_interval=20, worker_ttl=35).work(with_scheduler=False, logging_level="WARNING")
        break
    except Exception as e:
        print("worker:", e, flush=True); time.sleep(1)
'''
WSGI = '''import os
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "netbox.settings")
from netbox.wsgi import application
from whitenoise import WhiteNoise
application = WhiteNoise(application, root="/app/netbox/root/static", prefix="static/")
''' + COOKIES


class Recipe(PyApp):
    versions = ("4.7.7", "4.7.8")
    services = ("pg", "valkey")
    variants = ("p",)
    memory = 768
    # strawberry_django всегда загружает django.contrib.gis, а тот сразу заводит
    # обратный вызов ctypes.
    keys = {"jit": True}
    health = "/login/"

    def build(self, b):
        (b.out / "root/conf").mkdir(parents=True)
        (b.out / "root/conf/configuration.py").write_text(CONF)
        for path, text in {"ready.py": READY, "worker.py": WORKER, "stand_wsgi.py": WSGI}.items():
            (b.out / path).write_text(text)
        # psycopg[c] собирают из исходников; то же расширение есть готовым.
        self.pip(b, "netbox=={V}", "--no-deps", extra="sed -n 's/^Requires-Dist: //p' lib/netbox-*.dist-info/METADATA | grep -v 'extra ==' | grep -vE '^(mkdocs|zensical|gunicorn)' | sed 's/psycopg\\[c,pool\\]/psycopg[binary,pool]/' >r.txt")
        self.pip(b, "-r./r.txt", "whitenoise", "uvicorn==0.58.0", extra="NETBOX_ROOT=/app/netbox/root SECRET_KEY=x23456789012345678901234567890 SITE_URL=http://x python -m netbox collectstatic --noinput")
        self.finish(b)

    def env(self, v):
        return super().env(v) | {"NETBOX_ROOT": "/app/netbox/root", "REDIS_HOST": self.target.host, "REDIS_PASSWORD": self.pw, "REDIS_DB": str(self.db)}

    def programs(self, v):
        return {"ready": self.run(v, "{HERE}/ready.py", job=True), "": self.run(v, "{HERE}/serve.py", "stand_wsgi:application", "wsgi"), "worker": self.run(v, "{HERE}/worker.py", memory_mib=512)}

    def setup(self, s):
        s.http.headers.pop("Authorization", None)
        a = s.http("POST", "/api/users/tokens/provision/", {"username": "root1", "password": s.admin}, timeout=60).json
        s.http.headers["Authorization"] = f"Bearer nbt_{a['key']}.{a['token']}" if a.get("version") == 2 else "Token " + (a.get("token") or a["key"])

    def main(self, s):
        s.http("GET", "/login/").find("(<html)")
        assert s.http("GET", "/static/netbox.css").body
        if not self.has(s, "hello"):
            self.write(s, "hello")
        # Системное задание ставит рабочий, он же его и выполняет.
        for _ in range(120):
            if any(j["status"]["value"] == "completed" for j in s.http("GET", "/api/core/jobs/?limit=50").json["results"]):
                return
            time.sleep(0.5)
        raise AssertionError("рабочий не выполнил ни одного задания")

    def write(self, s, mark):
        s.http("POST", "/api/dcim/sites/", {"name": mark, "slug": mark, "status": "active"}, timeout=20)

    def has(self, s, mark):
        return s.http("GET", f"/api/dcim/sites/?slug={mark}").json["count"] == 1
