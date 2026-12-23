"""Label Studio: проекты разметки через REST."""
from _pyimg import COOKIES, ImageApp

READY = '''import os
from django.core.management import execute_from_command_line as run
import stand
run(["label-studio", "migrate", "--noinput"])
from organizations.models import Organization
from rest_framework.authtoken.models import Token
from users.models import User
if not User.objects.filter(email="root1@example.com").exists():
    u = User.objects.create_user("root1@example.com", os.environ["ADMIN_PASSWORD"])
    u.active_organization = Organization.create_organization(created_by=u, title="Stand")
    u.save()
u = User.objects.get(email="root1@example.com")
o = u.active_organization
o.jwt.legacy_api_tokens_enabled = True
o.jwt.save()
Token.objects.filter(user=u).delete()
Token.objects.create(user=u, key=os.environ["SECRET_KEY"][:40])
'''
# Пакет ищет свои части с верхнего уровня: core, users, …
STAND = '''import os, sys
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "core.settings.label_studio")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)) + "/lib/label_studio")
import django
django.setup()
'''
WSGI = "import stand\nfrom django.core.wsgi import get_wsgi_application\napplication = get_wsgi_application()\n" + COOKIES
CONFIG = '<View><Text name="t" value="$text"/><Choices name="c" toName="t"><Choice value="a"/><Choice value="b"/></Choices></View>'


class Recipe(ImageApp):
    versions = ("1.23.1", "1.23.2")
    image = "python:3.12-slim-trixie"
    python = "3.12"
    memory = 1024
    health = "/health"

    def build(self, b):
        for path, text in {"ready.py": READY, "stand.py": STAND, "stand_wsgi.py": WSGI}.items():
            (b.out / path).write_text(text)
        # Готовых numpy и pandas нужных версий под Python 3.14 нет.
        self.pip_inside(b, f"pip install -q --no-compile --target $O/lib label-studio=={b.v} uvicorn==0.58.0; find $O/lib/web -name '*.map' -delete 2>/dev/null || true",
                        # Версию спрашивает у git через оболочку и ждёт только его отказ, а не отсутствие /bin/sh.
                        "f=$O/lib/label_studio/core/version.py; grep -q 'except CalledProcessError:' $f; sed -i 's/except CalledProcessError:/except (CalledProcessError, OSError):/' $f",
                        "cd $O; SENTRY_DSN= FRONTEND_SENTRY_DSN= BASE_DATA_DIR=/tmp/ls PYTHONPATH=$O/lib python -c \"import stand; from django.core.management import call_command; call_command('collectstatic', '--noinput')\"")
        self.take(b)
        self.finish(b)

    def env(self, v):
        e = super().env(v) | {"BASE_DATA_DIR": "/data", "LABEL_STUDIO_HOST": self.site, "HOST": self.site, "COLLECT_ANALYTICS": "false", "LATEST_VERSION_CHECK": "false", "SENTRY_DSN": "", "FRONTEND_SENTRY_DSN": "", "LABEL_STUDIO_DISABLE_SIGNUP_WITHOUT_LINK": "true",
                              "PYTHONPATH": "/app/labelstudio:/app/labelstudio/lib", "DEBUG": "false"}
        if v == "p":
            e |= {"DJANGO_DB": "default", "POSTGRE_USER": self.name, "POSTGRE_PASSWORD": self.pw, "POSTGRE_NAME": self.name, "POSTGRE_HOST": self.target.host, "POSTGRE_PORT": "5432"}
        return e

    def programs(self, v):
        return {"ready": self.run(v, "{HERE}/ready.py", job=True), "": self.run(v, "{HERE}/serve.py", "stand_wsgi:application", "wsgi")}

    def setup(self, s):
        s.http.headers["Authorization"] = "Token " + s.pw[:40]

    def main(self, s):
        s.http("GET", "/user/login/").find("(<html|<!DOCTYPE html|<!doctype html)")
        p = s.http("POST", "/api/projects/", {"title": "hello", "label_config": CONFIG}, timeout=60).json["id"]
        s.http("POST", f"/api/projects/{p}/import", [{"text": "one"}, {"text": "two"}], timeout=60)
        t = s.http("GET", f"/api/tasks?project={p}").json["tasks"]
        assert len(t) == 2, t
        s.http("POST", f"/api/tasks/{t[0]['id']}/annotations/", {"result": [{"from_name": "c", "to_name": "t", "type": "choices", "value": {"choices": ["a"]}}]}, timeout=30)
        assert '"a"' in s.http("GET", f"/api/projects/{p}/export?exportType=JSON", timeout=60).text

    def write(self, s, mark):
        s.http("POST", "/api/projects/", {"title": mark}, timeout=20)

    def has(self, s, mark):
        return s.http("GET", f"/api/projects/?title={mark}").json["count"] >= 1
