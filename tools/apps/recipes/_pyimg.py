"""Сервисы, которые выходят только образом Docker: пакеты, библиотеки и, если
версия не та, что у базы, свой Python — из образа в /app/ИМЯ."""
import shlex
from _py import PyApp

# Библиотеки системы, которых нет в базе: всё, что нужно файлам .so, кроме glibc.
LIBS = """find {where} -name '*.so*' -type f | xargs -r ldd 2>/dev/null | sed -n 's/.* => \\(\\/[^ ]*\\) .*/\\1/p' | sort -u | grep -E '^/(usr/)?(local/)?lib/' |
  grep -vE '/(ld-linux|libc|libm|libdl|librt|libpthread|libutil|libresolv|libnss_[a-z]*|libpython3|libstdc\\+\\+|libgcc_s)[-.0-9a-z]*\\.so' | grep -v '/python3' | while read f; do cp -nL "$f" $O/_lib/; done"""


# Django под WSGI ставит пробел перед значением Set-Cookie: h11 такое не отправляет.
COOKIES = """
def application(environ, start, app=application):
    return app(environ, lambda status, headers, *more: start(status, [(k, v.strip()) for k, v in headers], *more))
"""


def celery(module, *flags, name="app"):
    """Текст программы: рабочий Celery с потоками и без удалённого управления."""
    args = ["worker", "--loglevel=warning", "--without-gossip", "--without-mingle", *(flags or ("--pool=threads", "--concurrency=4"))]
    return f"from {module} import {name} as app\napp.conf.worker_enable_remote_control = False\napp.worker_main({args})\n"


class ImageApp(PyApp):
    python = ""               # "3.12" — Python образа вместо того, что в базе
    image = ""                # образ; {V} — версия
    more_env = {}
    app = property(lambda self: f"/app/{self.name}")

    def inside(self, b, command, args=""):
        """Команда в образе сервиса от root; каталог сервиса — /o."""
        ref = self.image.replace("{V}", b.v)
        b.sh(f"docker image inspect '{ref}' >/dev/null 2>&1 || docker pull -q '{ref}'")
        b.sh(f'docker run --rm --user 0 --entrypoint sh -e O=/o {args} -v "$OUT":/o -w / \'{ref}\' -ec {shlex.quote(command)}')

    def pip_inside(self, b, *lines):
        """pip под Python образа: сервис, у которого нет готовых пакетов под Python базы."""
        self.inside(b, "; ".join(lines), args="-e PIP_CACHE_DIR=/cache -e PIP_ROOT_USER_ACTION=ignore -v /srv/apps/pip:/cache")

    def take(self, b, *commands, extra=""):
        """commands кладут пакеты в $O/lib и код в $O; дальше — Python и библиотеки."""
        steps = ["mkdir -p $O/_lib", *commands]
        if self.python:
            p = self.python
            steps += [f"mkdir -p $O/_py/bin $O/_py/lib; cp -L /usr/local/bin/python{p} $O/_py/bin/; cp -a /usr/local/lib/python{p} $O/_py/lib/; cd $O/_py/lib/python{p}; rm -rf site-packages test idlelib tkinter turtledemo ensurepip config-*; cd /; cp -L /usr/local/lib/libpython{p}.so.1.0 $O/_lib/"]
        self.inside(b, "; ".join(steps) + "\n" + LIBS.replace("{where}", "$O/lib" + (" $O/_py" if self.python else "")) + (f"\n{extra}" if extra else ""))

    def finish(self, b):
        super_serve = PyApp.finish.__globals__["SERVE"]
        (b.out / "serve.py").write_text(super_serve)
        python = f"$O/_py/bin/python{self.python}" if self.python else "/usr/local/bin/python3"
        self.inside(b, f"cd $O; find lib -name tests -type d -prune -exec rm -rf {{}} + ; find . -name '*.pyi' -delete; find . -name __pycache__ -type d -prune -exec rm -rf {{}} + ; " + (f"PYTHONHOME=$O/_py LD_LIBRARY_PATH=$O/_lib " if self.python else "") + f"{python} -m compileall -q -j 4 --invalidation-mode unchecked-hash . >/dev/null || true; "
                       "[ \"$(find . -name '*.pyc' | wc -l)\" -gt 100 ] || { echo нет байт-кода; exit 1; }")

    def env(self, v):
        e = super().env(v) | {"LD_LIBRARY_PATH": f"{self.app}/_lib"}
        return e | ({"PYTHONHOME": f"{self.app}/_py"} if self.python else {})

    def run(self, v, *command, **keys):
        r = super().run(v, *command, **keys)
        if self.python:
            r["command"][0] = f"{self.app}/_py/bin/python{self.python}"
        return r
