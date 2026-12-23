"""pretix: билеты; коды скидок через REST, отчёты — рабочим Celery."""
import time
from _py import PyApp
from _pyimg import COOKIES, celery

READY = '''import os, sys
os.environ["DJANGO_SETTINGS_MODULE"] = "pretix.settings"
from django.core.management import execute_from_command_line as run
run(["pretix", "migrate", "--noinput"])
from datetime import datetime, timezone
from django.contrib.auth import get_user_model
from django_scopes import scopes_disabled
from pretix.base.models import Event, Organizer, Team, TeamAPIToken
User = get_user_model()
with scopes_disabled():
    if not User.objects.filter(email="root1@example.com").exists():
        u = User.objects.create_superuser("root1@example.com", os.environ["ADMIN_PASSWORD"])
        o = Organizer.objects.create(name="Stand", slug="stand")
        keys = {f.name: True for f in Team._meta.get_fields() if f.name.startswith("can_") or f.name in ("all_events", "all_event_permissions", "all_organizer_permissions")}
        t = Team.objects.create(organizer=o, name="all", **keys)
        t.members.add(u)
        TeamAPIToken.objects.create(team=t, name="stand", token=(os.environ["SECRET_KEY"] * 3)[:64])
        e = Event.objects.create(organizer=o, name="Show", slug="show", currency="EUR", date_from=datetime(2030, 1, 1, tzinfo=timezone.utc), live=True, plugins="pretix.plugins.sendmail,pretix.plugins.reports,pretix.plugins.checkinlists")
        i = e.items.create(name="Ticket", default_price=0)
        q = e.quotas.create(name="all", size=None)
        q.items.add(i)
'''
WSGI = '''import os
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "pretix.settings")
from pretix.wsgi import application
from django.conf import settings
from whitenoise import WhiteNoise
application = WhiteNoise(application, root=settings.STATIC_ROOT, prefix="static/")
''' + COOKIES


class Recipe(PyApp):
    versions = ("2026.10.1", "2026.10.2")
    services = ("pg", "valkey")
    variants = ("p",)
    memory = 768
    health = "/healthcheck/"

    def build(self, b):
        for path, text in {"ready.py": READY, "stand_wsgi.py": WSGI, "worker.py": celery("pretix.celery_app")}.items():
            (b.out / path).write_text(text)
        self.pip(b, "pretix=={V}", "whitenoise", "uvicorn==0.58.0")
        self.finish(b)

    def env(self, v):
        t = self.target
        redis = f"redis://:{self.pw}@{t.host}:6379/{self.db}"
        return super().env(v) | {"DATA_DIR": "/data", "PRETIX_PRETIX_URL": self.site, "PRETIX_PRETIX_CACHEDIR": "/data/cache", "PRETIX_DJANGO_SECRET": self.pw, "PRETIX_DATABASE_BACKEND": "postgresql", "PRETIX_DATABASE_NAME": "pretix", "PRETIX_DATABASE_USER": "pretix", "PRETIX_DATABASE_PASSWORD": self.pw,
                                 "PRETIX_DATABASE_HOST": t.host, "PRETIX_DATABASE_PORT": "5432", "PRETIX_REDIS_LOCATION": redis, "PRETIX_REDIS_SESSIONS": "true", "PRETIX_CELERY_BROKER": redis, "PRETIX_CELERY_BACKEND": redis, "PRETIX_PRETIX_ECB_RATES": "false"}

    def programs(self, v):
        return {"ready": self.run(v, "{HERE}/ready.py", job=True), "": self.run(v, "{HERE}/serve.py", "stand_wsgi:application", "wsgi"),
                "worker": self.run(v, "{HERE}/worker.py")}

    def setup(self, s):
        s.http.headers["Authorization"] = "Token " + (s.pw * 3)[:64]

    def main(self, s):
        s.http("GET", "/stand/show/").find("(Ticket)")
        s.http("GET", "/control/login").find("(<html)")
        if not self.has(s, "hello"):
            self.write(s, "hello")
        e = "/api/v1/organizers/stand/events/show/"
        item = s.http("GET", e + "items/").json["results"][0]["id"]
        s.http("POST", e + "orders/", {"email": "a@example.com", "locale": "en", "sales_channel": "web", "positions": [{"positionid": 1, "item": item, "variation": None, "price": "0.00", "attendee_name_parts": {}, "answers": [], "subevent": None}]}, timeout=30)
        url = s.http("POST", e + "exporters/orderlist/run/", {"_format": "orders:default", "paid_only": False}, timeout=30).json["download"]
        for _ in range(120):
            a = s.http("GET", url[url.index("/api/"):], ok=(200, 409))
            if a.status == 200:
                assert b"a@example.com" in a.body
                return
            time.sleep(0.5)
        raise AssertionError("отчёт не готов")

    def write(self, s, mark):
        s.http("POST", "/api/v1/organizers/stand/events/show/vouchers/", {"code": mark.upper() + "000", "max_usages": 1, "tag": mark}, timeout=20)

    def has(self, s, mark):
        return s.http("GET", f"/api/v1/organizers/stand/events/show/vouchers/?tag={mark}").json["count"] == 1
