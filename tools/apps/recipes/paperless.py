"""Paperless-ngx: метки и документы; документ разбирает рабочий Celery с потоками.

OCR, PDF из писем и миниатюры PDF делают внешние программы (tesseract, gs,
qpdf) — их WS-OS не запускает: здесь только текстовые документы."""
import time
from _pyimg import ImageApp, celery

READY = '''import os
os.environ["DJANGO_SETTINGS_MODULE"] = "paperless.settings"
for d in ("db", "media", "consume", "scratch"): os.makedirs("/data/" + d, exist_ok=True)
from django.core.management import execute_from_command_line as run
run(["manage.py", "migrate", "--noinput", "--skip-checks"])
run(["manage.py", "document_index", "reindex", "--if-needed", "--no-progress-bar", "--skip-checks"])
from django.contrib.auth.models import User
from rest_framework.authtoken.models import Token
u = User.objects.filter(username="root1").first() or User.objects.create_superuser("root1", "r@example.com", os.environ["ADMIN_PASSWORD"])
Token.objects.get_or_create(user=u, defaults={"key": os.environ["SECRET_KEY"][:40]})
'''
WORKER = 'import os\nos.environ["DJANGO_SETTINGS_MODULE"] = "paperless.settings"\n' + celery("paperless", "--pool=threads", "--concurrency=2", name="celery_app")


class Recipe(ImageApp):
    versions = ("3.6.2", "3.6.3")
    services = ("pg", "valkey")
    variants = ("p",)
    image = "ghcr.io/paperless-ngx/paperless-ngx:{V}"
    memory = 1024
    health = "/accounts/login/"

    def build(self, b):
        # Страницы — только английские: переводы весят полгигабайта. torch нужен только разбору документов языковой моделью (он выключен).
        self.take(b, "mkdir $O/lib; cd /usr/local/lib/python3.14/site-packages; tar cf - --exclude=./torch --exclude='./torch-*' --exclude=./torchgen --exclude=./functorch --exclude=./sympy --exclude=./hf_xet --exclude=./granian --exclude=./pip . | tar xf - -C $O/lib; cd /",
                  "mkdir $O/site; cp -a /usr/src/paperless/src $O/site/; cp -rL /usr/src/paperless/static $O/site/; cd $O/site/static/frontend; ls | grep -v en-US | xargs rm -rf; cd /; find $O/site/src -name static -type d -prune -exec rm -rf {} +; find $O/site -name tests -type d -prune -exec rm -rf {} +", "cp -L /usr/share/fonts/truetype/liberation*/LiberationSerif-Regular.ttf $O/font.ttf; cp -L /usr/lib/x86_64-linux-gnu/libmagic.so.1 $O/_lib/; cp -L /usr/lib/file/magic.mgc $O/_lib/")
        # В образе — granian, он запускает рабочие процессы; здесь один процесс uvicorn.
        self.pip(b, "uvicorn==0.58.0")
        for path, text in {"ready.py": READY, "worker.py": WORKER}.items():
            (b.out / path).write_text(text)
        self.finish(b)

    def env(self, v):
        t = self.target
        return super().env(v) | {"PYTHONPATH": "/app/paperless/site/src:/app/paperless/lib", "APP_DIR": "/app/paperless/site/src", "DJANGO_SETTINGS_MODULE": "paperless.settings", "MAGIC": "/app/paperless/_lib/magic.mgc", "LANG": "C.UTF-8",
                                 "PAPERLESS_SECRET_KEY": self.pw, "PAPERLESS_URL": self.site, "PAPERLESS_ALLOWED_HOSTS": "*", "PAPERLESS_REDIS": f"redis://:{self.pw}@{t.host}:6379/{self.db}", "PAPERLESS_DBENGINE": "postgresql", "PAPERLESS_DBHOST": t.host, "PAPERLESS_DBPORT": "5432",
                                 "PAPERLESS_DBNAME": "paperless", "PAPERLESS_DBUSER": "paperless", "PAPERLESS_DBPASS": self.pw, "PAPERLESS_DATA_DIR": "/data/db", "PAPERLESS_MEDIA_ROOT": "/data/media", "PAPERLESS_CONSUMPTION_DIR": "/data/consume", "PAPERLESS_SCRATCH_DIR": "/data/scratch",
                                 "PAPERLESS_STATICDIR": "/app/paperless/site/static", "PAPERLESS_THUMBNAIL_FONT_NAME": "/app/paperless/font.ttf", "PAPERLESS_TIME_ZONE": "UTC", "PAPERLESS_ENABLE_UPDATE_CHECK": "false", "PAPERLESS_AI_ENABLED": "false", "PAPERLESS_TASK_WORKERS": "2", "PAPERLESS_THREADS_PER_WORKER": "1"}

    def programs(self, v):
        return {"ready": self.run(v, "{HERE}/ready.py", job=True), "": self.run(v, "{HERE}/serve.py", "paperless.asgi:application"), "worker": self.run(v, "{HERE}/worker.py")}

    def setup(self, s):
        s.http.headers["Authorization"] = "Token " + s.pw[:40]

    def main(self, s):
        s.http("GET", "/accounts/login/").find("(<html)")
        if not self.has(s, "hello"):
            self.write(s, "hello")
        mark = f"letter{time.time_ns()}"
        s.http("POST", "/api/documents/post_document/", form={"title": mark}, files={"document": (mark + ".txt", f"text of {mark}\n".encode(), "text/plain")}, timeout=60)
        for _ in range(180):
            a = s.http("GET", f"/api/documents/?title__iexact={mark}").json
            if a["count"]:
                assert mark in s.http("GET", f"/api/documents/{a['results'][0]['id']}/").json["content"]
                assert s.http("GET", f"/api/documents/?query={mark}").json["count"] == 1
                return
            time.sleep(0.5)
        raise AssertionError("документ не разобран: " + str(s.http("GET", "/api/tasks/").json)[:400])

    def write(self, s, mark):
        s.http("POST", "/api/tags/", {"name": mark}, timeout=20)

    def has(self, s, mark):
        return s.http("GET", f"/api/tags/?name__iexact={mark}").json["count"] == 1
