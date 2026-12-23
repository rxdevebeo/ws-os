"""Wagtail: сайт по шаблону `wagtail start`, страницы через админку."""
import re
from _py import PyApp

SETTINGS = '''
from .base import *
import os
E = os.environ
SECRET_KEY, DEBUG, ALLOWED_HOSTS = E["SECRET_KEY"], False, ["*"]
CSRF_TRUSTED_ORIGINS = [E["SITE_URL"]]
WAGTAILADMIN_BASE_URL = E["SITE_URL"]
MIDDLEWARE.insert(1, "whitenoise.middleware.WhiteNoiseMiddleware")
STATIC_ROOT, MEDIA_ROOT = "/app/wagtail/static", "/data/media"
STORAGES["staticfiles"] = {"BACKEND": "django.contrib.staticfiles.storage.StaticFilesStorage"}
if E.get("DB_HOST"):
    INSTALLED_APPS += ["django.contrib.postgres"]
    DATABASES = {"default": {"ENGINE": "django.db.backends.postgresql", "NAME": E["DB_NAME"], "USER": E["DB_USER"], "PASSWORD": E["DB_PASSWORD"], "HOST": E["DB_HOST"], "PORT": E["DB_PORT"], "CONN_MAX_AGE": 60, "CONN_HEALTH_CHECKS": True, "OPTIONS": {"connect_timeout": 5}}}
else:
    DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": "/data/db.sqlite3", "OPTIONS": {"timeout": 10, "transaction_mode": "IMMEDIATE"}}}
'''
READY = '''import os, sys
os.environ["DJANGO_SETTINGS_MODULE"] = "site_.settings.stand"
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__))]
from django.core.management import execute_from_command_line
execute_from_command_line(["manage.py", "migrate", "--noinput"])
from django.contrib.auth.models import User
User.objects.filter(username="root1").exists() or User.objects.create_superuser("root1", "r@apps.test", os.environ["ADMIN_PASSWORD"])
'''


class Recipe(PyApp):
    public = True
    versions = ("8.0.2", "8.1.1")

    def build(self, b):
        env = "SECRET_KEY=x SITE_URL=http://x DJANGO_SETTINGS_MODULE=site_.settings.stand"
        self.pip(b, "wagtail=={V}", "psycopg[binary]==3.3.10", "whitenoise", "uvicorn==0.58.0", extra="python lib/bin/wagtail start site_ .")
        (b.out / "site_/settings/stand.py").write_text(SETTINGS)
        (b.out / "ready.py").write_text(READY)
        self.py(b, f"{env} python manage.py collectstatic --noinput")
        self.finish(b)

    def env(self, v):
        return super().env(v) | {"DJANGO_SETTINGS_MODULE": "site_.settings.stand"}

    def programs(self, v):
        return {"ready": self.run(v, "{HERE}/ready.py", job=True), "": self.run(v, "{HERE}/serve.py", "site_.wsgi:application", "wsgi")}

    def token(self, a):
        return a.find(r'name="csrfmiddlewaretoken" value="([^"]*)"')

    def setup(self, s):
        s.http.jar.clear()
        s.http.headers |= {"Referer": s.http.base + "/admin/", "Origin": s.http.base}
        s.http("POST", "/admin/login/", form={"csrfmiddlewaretoken": self.token(s.http("GET", "/admin/login/")), "username": "root1", "password": s.admin, "next": "/admin/"}).find("(Wagtail)")
        s.form = self.token(s.http("GET", "/admin/pages/add/home/homepage/3/"))

    def main(self, s):
        if not self.has(s, "hellopage"):  # адрес страницы занят со второго раза
            self.write(s, "hellopage")
        s.http("GET", "/hellopage/").find("(hellopage)")
        assert s.http("GET", "/static/wagtailadmin/css/core.css").body

    def write(self, s, mark):
        a = s.http("POST", "/admin/pages/add/home/homepage/3/", form={"csrfmiddlewaretoken": s.form, "title": mark, "slug": mark, "action-publish": "action-publish", "comments-TOTAL_FORMS": 0, "comments-INITIAL_FORMS": 0}, timeout=15)
        if "could not be created" in a.text:
            raise RuntimeError("страница не создана: " + a.plain[:200])

    def has(self, s, mark):
        return s.http("GET", f"/{mark}/", ok=None).status == 200
