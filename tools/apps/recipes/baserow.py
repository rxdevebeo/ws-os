"""Baserow (сервер API): таблицы и строки; выгрузку готовит рабочий Celery с потоками."""
import time
from _pyimg import ImageApp, celery

READY = '''import os
os.makedirs("/data/media", exist_ok=True)
from django.core.management import execute_from_command_line as run
run(["manage.py", "locked_migrate"])
'''
WORKER = celery("baserow.config.celery", "--pool=custom", "--concurrency=4", "--queues=celery,automation_workflow,export,chat_run")


class Recipe(ImageApp):
    versions = ("3.0.1", "3.0.2")
    services = ("pg", "valkey")
    variants = ("p",)
    image = "baserow/backend:{V}"
    memory = 1280
    health = "/api/_health/"

    def build(self, b):
        self.take(b, "cp -a /baserow/venv/lib/python3.14/site-packages $O/lib; rm -f $O/lib/_editable* $O/lib/_virtualenv*; mkdir -p $O/r/backend; cp -a /baserow/backend/src $O/r/backend/; mkdir -p $O/r/backend/templates; for x in premium enterprise; do mkdir -p $O/r/$x/backend; cp -a /baserow/$x/backend/src $O/r/$x/backend/; done",
                  "find $O/r -name tests -type d -prune -exec rm -rf {} +")
        for path, text in {"ready.py": READY, "worker.py": WORKER}.items():
            (b.out / path).write_text(text)
        self.finish(b)

    def env(self, v):
        t = self.target
        return super().env(v) | {"PYTHONPATH": ":".join(f"/app/baserow/{p}" for p in ("r/backend/src", "r/premium/backend/src", "r/enterprise/backend/src", "lib")), "DJANGO_SETTINGS_MODULE": "baserow.config.settings.base", "DATABASE_HOST": t.host, "DATABASE_PORT": "5432", "DATABASE_NAME": "baserow",
                                 "DATABASE_USER": "baserow", "DATABASE_PASSWORD": self.pw, "REDIS_URL": f"redis://:{self.pw}@{t.host}:6379/{self.db}", "BASEROW_JWT_SIGNING_KEY": self.pw, "BASEROW_PUBLIC_URL": self.site, "PUBLIC_BACKEND_URL": self.site, "PUBLIC_WEB_FRONTEND_URL": self.site,
                                 "BASEROW_EXTRA_ALLOWED_HOSTS": "*", "MEDIA_ROOT": "/data/media", "MIGRATE_ON_STARTUP": "false", "SYNC_TEMPLATES_ON_STARTUP": "false", "BASEROW_TRIGGER_SYNC_TEMPLATES_AFTER_MIGRATION": "false", "BASEROW_DISABLE_ANONYMOUS_TELEMETRY": "true",
                                 "CELERY_CUSTOM_WORKER_POOL": "baserow.config.celery:ThreadsPool", "BASEROW_ACCESS_TOKEN_LIFETIME_MINUTES": "1440"}

    def programs(self, v):
        return {"ready": self.run(v, "{HERE}/ready.py", job=True), "": self.run(v, "{HERE}/serve.py", "baserow.config.asgi:application", env={"APP_DIR": "/app/baserow/r/backend"}), "worker": self.run(v, "{HERE}/worker.py")}

    def setup(self, s):
        who = {"email": "root1@example.com", "password": s.pw[:40]}
        s.http.headers.pop("Authorization", None)
        a = s.http("POST", "/api/user/", who | {"name": "Root", "authenticate": True}, ok=None, timeout=60)
        if a.status != 200:
            a = s.http("POST", "/api/user/token-auth/", who, timeout=60)
        s.http.headers["Authorization"] = "JWT " + (a.json.get("access_token") or a.json["token"])
        if "table" not in s.memo:
            w = s.http("POST", "/api/workspaces/", {"name": "stand"}).json["id"]
            d = s.http("POST", f"/api/applications/workspace/{w}/", {"name": "stand", "type": "database"}).json["id"]
            t = s.http("POST", f"/api/database/tables/database/{d}/", {"name": "notes", "data": [["Name"], ["first"]], "first_row_header": True}, timeout=60).json["id"]
            f = s.http("GET", f"/api/database/fields/table/{t}/").json
            s.memo |= {"table": t, "field": next(x["id"] for x in f if x["primary"])}

    def main(self, s):
        self.write(s, "hello")
        assert self.has(s, "hello")
        x = s.http("POST", f"/api/database/export/table/{s.memo['table']}/", {"exporter_type": "csv", "export_charset": "utf-8", "csv_column_separator": ",", "csv_include_header": True}).json["id"]
        for _ in range(120):
            state = s.http("GET", f"/api/database/export/{x}/").json
            if state["state"] in ("finished", "failed", "cancelled"):
                assert state["state"] == "finished", state
                return
            time.sleep(0.5)
        raise AssertionError("выгрузка не готова")

    def write(self, s, mark):
        s.http("POST", f"/api/database/rows/table/{s.memo['table']}/", {f"field_{s.memo['field']}": mark}, timeout=20)

    def has(self, s, mark):
        return s.http("GET", f"/api/database/rows/table/{s.memo['table']}/?filter__field_{s.memo['field']}__equal={mark}").json["count"] >= 1
