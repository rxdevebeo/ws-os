"""Django: заметки; у p запись уходит в очередь Celery (RabbitMQ), рабочий — отдельная программа с потоками."""
import time
from _py import PyApp

FILES = {
    "site_/__init__.py": "from .celery import app as celery_app\n",
    "site_/celery.py": '''import os
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "site_.settings")
from celery import Celery
app = Celery("site_", broker=os.environ.get("BROKER"))
app.conf.update(task_ignore_result=True, task_acks_late=True, broker_connection_retry_on_startup=True, broker_connection_timeout=4, broker_heartbeat=10,
                broker_transport_options={"confirm_publish": True}, worker_send_task_events=False,
                worker_enable_remote_control=False,  # очередь управления одна на имя узла: при замене на ходу её ещё держит прежний рабочий
                broker_connection_max_retries=None)
if os.environ.get("DB_CA"):
    import ssl
    app.conf.broker_use_ssl = {"ca_certs": os.environ["DB_CA"], "cert_reqs": ssl.CERT_REQUIRED, "server_hostname": os.environ["DB_HOST"]}
app.autodiscover_tasks(["notes"])
''',
    "site_/settings.py": '''import os
E = os.environ
SECRET_KEY, DEBUG, ALLOWED_HOSTS = E["SECRET_KEY"], False, ["*"]
CSRF_TRUSTED_ORIGINS = [E["SITE_URL"]]
INSTALLED_APPS = ["django.contrib.admin", "django.contrib.auth", "django.contrib.contenttypes", "django.contrib.sessions", "django.contrib.messages", "django.contrib.staticfiles", "notes"]
MIDDLEWARE = ["django.middleware.security.SecurityMiddleware", "whitenoise.middleware.WhiteNoiseMiddleware", "django.contrib.sessions.middleware.SessionMiddleware", "django.middleware.common.CommonMiddleware",
              "django.middleware.csrf.CsrfViewMiddleware", "django.contrib.auth.middleware.AuthenticationMiddleware", "django.contrib.messages.middleware.MessageMiddleware"]
ROOT_URLCONF, WSGI_APPLICATION, STATIC_URL, STATIC_ROOT = "notes.urls", None, "static/", "/app/django/static"
TEMPLATES = [{"BACKEND": "django.template.backends.django.DjangoTemplates", "APP_DIRS": True, "OPTIONS": {"context_processors": ["django.template.context_processors.request", "django.contrib.auth.context_processors.auth", "django.contrib.messages.context_processors.messages"]}}]
DATABASES = {"default": {"ENGINE": "django.db.backends.postgresql", "NAME": E["DB_NAME"], "USER": E["DB_USER"], "PASSWORD": E["DB_PASSWORD"], "HOST": E["DB_HOST"], "PORT": E["DB_PORT"], "CONN_HEALTH_CHECKS": True, "CONN_MAX_AGE": 60, "OPTIONS": {"connect_timeout": 5}}
             if E.get("DB_HOST") else {"ENGINE": "django.db.backends.sqlite3", "NAME": "/data/db.sqlite3", "OPTIONS": {"timeout": 10, "transaction_mode": "IMMEDIATE", "init_command": "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL"}}}
DEFAULT_AUTO_FIELD, USE_TZ = "django.db.models.BigAutoField", True
''',
    "notes/__init__.py": "",
    "notes/models.py": "from django.db import models\nclass Note(models.Model):\n    title = models.CharField(max_length=200, unique=True)\n    def __str__(self): return self.title\n",
    "notes/admin.py": "from django.contrib import admin\nfrom .models import Note\nadmin.site.register(Note)\n",
    "notes/tasks.py": "from celery import shared_task\nfrom .models import Note\n@shared_task(bind=True, max_retries=None, default_retry_delay=1)\ndef add(self, title):\n    try:\n        Note.objects.get_or_create(title=title)\n    except Exception as e:\n        raise self.retry(exc=e, countdown=1)\n",
    "notes/urls.py": '''import json, os
from django.contrib import admin
from django.http import HttpResponse, JsonResponse
from django.urls import path
from django.views.decorators.csrf import csrf_exempt
from .models import Note
from .tasks import add
@csrf_exempt
def notes(r):
    if r.method == "GET":
        return JsonResponse(list(Note.objects.filter(title=r.GET.get("title")).values("title")), safe=False)
    title = json.loads(r.body)["title"]
    add.apply_async([title], retry=False) if os.environ.get("BROKER") else Note.objects.get_or_create(title=title)
    return JsonResponse({"title": title})
urlpatterns = [path("", lambda r: HttpResponse(f"<h1>notes: {Note.objects.count()}</h1>")), path("api/notes", notes), path("admin/", admin.site.urls)]
''',
    "site_/asgi.py": 'import os\nos.environ.setdefault("DJANGO_SETTINGS_MODULE", "site_.settings")\nfrom django.core.asgi import get_asgi_application\napplication = get_asgi_application()\n',
    "manage.py": '''import os, sys
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "site_.settings")
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__))]
from django.core.management import execute_from_command_line
if sys.argv[1] == "ready":
    execute_from_command_line(["manage.py", "migrate", "--noinput"])
    from django.contrib.auth.models import User
    User.objects.filter(username="root1").exists() or User.objects.create_superuser("root1", "r@apps.test", os.environ["ADMIN_PASSWORD"])
else:
    execute_from_command_line(sys.argv)
''',
}


class Recipe(PyApp):
    versions = ("6.0.11", "6.1.4")
    services = ("pg", "rabbit")
    public = True
    files = FILES

    def build(self, b):
        for path, text in self.files.items():
            (b.out / path).parent.mkdir(parents=True, exist_ok=True)
            (b.out / path).write_text(text)
        env = "SECRET_KEY=x SITE_URL=http://x "
        self.pip(b, "django=={V}", "celery==5.7.0", "psycopg[binary]==3.3.10", "whitenoise", "uvicorn==0.58.0", extra=f"{env} python manage.py makemigrations notes && {env} python manage.py collectstatic --noinput")
        self.finish(b)

    def env(self, v):
        t = self.target
        e = super().env(v)
        if v == "p":
            e["BROKER"] = f"amqp://stand:{self.pw}@{t.host}:{t.port('rabbit')}/{self.name}"
            if t.public:
                e["DB_CA"] = "/etc/stand-ca.pem"
        return e

    def programs(self, v):
        p = {"ready": self.run(v, "{HERE}/manage.py", "ready", job=True), "": self.run(v, "{HERE}/serve.py", "site_.asgi:application")}
        if v == "p":
            p["worker"] = self.run(v, "-m", "celery", "-A", "site_", "--workdir", "{HERE}", "worker", "--pool=threads", "--concurrency=4", "-l", "warning", "--without-gossip", "--without-mingle", data=None)
        return p

    def main(self, s):
        s.http("GET", "/").find(r"(notes: \d+)")
        self.write(s, "hello")
        assert self.has(s, "hello")
        token = s.http("GET", "/admin/login/").find(r'name="csrfmiddlewaretoken" value="([^"]*)"')
        s.http("POST", "/admin/login/?next=/admin/", form={"csrfmiddlewaretoken": token, "username": "root1", "password": s.admin}, headers={"Referer": s.http.base + "/admin/login/", "Origin": s.http.base}).find("(Site administration)")
        assert s.http("GET", "/static/admin/css/base.css").body

    def write(self, s, mark):
        s.http("POST", "/api/notes", {"title": mark}, timeout=10)

    def has(self, s, mark):
        for _ in range(60):
            if s.http("GET", f"/api/notes?title={mark}").json:
                return True
            time.sleep(0.5)
        return False
