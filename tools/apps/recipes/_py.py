"""Общее для сервисов на Python: пакеты колёсами в /app/ИМЯ/lib, байт-код заранее."""
import json
from group import App

PYTHON = "/usr/local/bin/python3.14"
IMAGE = "python:3.14-slim-trixie"

# Без fork: один процесс uvicorn, WSGI — через пул потоков.
SERVE = '''import os, sys
sys.path[:0] = [os.environ["APP_DIR"]]
os.chdir(os.environ["APP_DIR"])
import uvicorn
uvicorn.run(sys.argv[1], host="127.0.0.1", port=int(os.environ["PORT"]), interface=sys.argv[2] if len(sys.argv) > 2 else "auto",
            log_level="warning", proxy_headers=True, timeout_graceful_shutdown=10, lifespan="auto")
'''


class PyApp(App):
    profile = "python"
    services = ("pg",)
    packages = ()             # строки pip; {V} — версия
    memory = 384
    keys = {}

    def pip(self, b, *packages, extra=""):
        """Пакеты и всё, что нужно собрать рядом: команда extra выполняется там же."""
        names = " ".join(json.dumps(p.replace("{V}", b.v)) for p in packages)
        self.py(b, f"pip install -q --disable-pip-version-check --root-user-action=ignore --no-compile --target /app/{self.name}/lib {names}" + (" && " + extra if extra else ""))

    def py(self, b, command, env=""):
        b.sh(f"docker run --rm -e PIP_CACHE_DIR=/cache -e PYTHONPATH=/app/{self.name}/lib -e HOME=/tmp {env} -v /srv/apps/pip:/cache "
             f'-v "$OUT":/app/{self.name} -w /app/{self.name} {IMAGE} sh -c {json.dumps(command)}')

    def finish(self, b):
        (b.out / "serve.py").write_text(SERVE)
        self.py(b, f"find . -name tests -path '*/lib/*' -prune -exec rm -rf {{}} + ; find . -name '*.pyi' -delete; python -m compileall -q -j 4 --invalidation-mode unchecked-hash . || true")

    def env(self, v):
        t = self.target
        here = f"/app/{self.name}"
        e = {"PYTHONPATH": here + "/lib", "APP_DIR": here, "PYTHONUNBUFFERED": "1", "TMPDIR": "/tmp", "SITE_URL": self.site, "SECRET_KEY": self.pw, "ADMIN_PASSWORD": "Stand-" + self.pw[:20]}
        if v == "p":
            e |= {"DB_HOST": t.host, "DB_PORT": "5432", "DB_NAME": self.name, "DB_USER": self.name, "DB_PASSWORD": self.pw}
            if t.public:
                e |= {"PGSSLMODE": "verify-full", "PGSSLROOTCERT": "/etc/stand-ca.pem"}
        return e

    def run(self, v, *command, job=False, **keys):
        base = dict(command=[PYTHON, *[c.replace("{HERE}", f"/app/{self.name}") for c in command]], env=self.env(v) | keys.pop("env", {}), file_locks=True, memory_mib=self.memory)
        if job:
            base |= {"job": True, "timeout_s": 900}
        return base | self.keys | keys
