#!/usr/bin/env bash
# Настоящие веб-проекты на Python для WS-OS (этап 12): скачивает закреплённые
# выпуски с GitHub, ставит зависимости (только wheel) в свои окружения,
# готовит каталог приложения и собирает rootfs (tools/py-rootfs.sh).
#   Datasette 0.65.7  (github.com/simonw/datasette, Apache-2.0) — интерфейс и
#                     JSON API к SQLite; база — демонстрационная fixtures.db
#                     проекта (tests/fixtures.py, как latest.datasette.io)
#   Healthchecks v5.1 (github.com/healthchecks/healthchecks, BSD-3) — Django и
#                     SQLite; статика и сжатие (collectstatic, compress) —
#                     здесь, как в docker/Dockerfile проекта; обёртки WS-OS —
#                     userland/python-apps/healthchecks
#   httpbin 0.10.4    (github.com/postmanlabs/httpbin, ISC) — Flask на
#                     сервере werkzeug с потоками: HTTP-сервис для проверки
#                     запросов и ответов; без базы и без правок кода
#   pypiserver 2.4.3  (github.com/pypiserver/pypiserver, zlib/libpng) —
#                     частный индекс PyPI: bottle на wsgiref (стандартная
#                     библиотека), пакеты и htpasswd на томе /data; passlib —
#                     проверка пароля, pip — зависимость проекта (для
#                     `update`); waitress в образ не кладётся: ему нужен
#                     pselect6, которого нет в профиле python
# Скачанное — в ~/.cache/wsos/realapp, приложения — в $WSOS_TARGET_DIR/realapp;
# rootfs — $WSOS_TARGET_DIR/rootfs-datasette и
# rootfs-healthchecks (и rootfs-httpbin, rootfs-pypiserver). Печатает пути
# к rootfs.
#   APPS  какие собрать: "datasette healthchecks httpbin pypiserver"
#         (по умолчанию — все четыре)
# Скачивание: git (неглубокий clone тега, коммит сверяется) и pip (PyPI,
# версии и суммы sha256 — tools/pylibs/realapp-ИМЯ.lock, правило 14 дней).
set -euo pipefail
cd "$(dirname "$0")/.."
repo=$PWD
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
built=${WSOS_TARGET_DIR:-$cache/target}
work=$cache/realapp
PY=${PY:-/usr/bin/python3.12}
APPS=${APPS:-datasette healthchecks httpbin pypiserver}
mkdir -p "$work/src"

# fetch ИМЯ URL ТЕГ КОММИТ
fetch() {
    local dir=$work/src/$1
    if [[ ! -d $dir ]]; then
        git -c advice.detachedHead=false clone -q --depth 1 --branch "$3" "$2" "$dir"
    fi
    local got
    got=$(git -C "$dir" rev-parse HEAD)
    [[ $got == "$4" ]] || { echo "$1: коммит $got, ожидался $4" >&2; exit 1; }
}

# venv ИМЯ [КАТАЛОГ] — окружение с wheel-пакетами из realapp-ИМЯ.lock; проект из
# КАТАЛОГА собирается там же, без загрузки. Прежнее окружение с другим списком
# строится заново: лишние пакеты попали бы в проверку.
venv() {
    local v=$work/venv-$1 lock=$repo/tools/pylibs/realapp-$1.lock
    local pip=("$cache/pylibs/venv/bin/pip" --python "$v/bin/python" install -q --disable-pip-version-check)
    cmp -s "$lock" "$v/wsos.lock" || rm -rf "$v"
    # pip — из общего окружения (tools/pylibs-trace.sh): в Ubuntu без пакета
    # python3-venv своего у нового окружения не будет. packaging нужен самой
    # сборке (tools/py-rootfs.sh разбирает им зависимости), в образ не идёт.
    [[ -x $v/bin/python ]] || "$PY" -m venv --without-pip "$v"
    "${pip[@]}" --only-binary=:all: --require-hashes -r "$lock"
    [[ -z ${2:-} ]] || "${pip[@]}" --no-deps --no-build-isolation "$2"
    "$cache/pylibs/venv/bin/pip" --python "$v/bin/python" check --disable-pip-version-check >&2
    cp "$lock" "$v/wsos.lock"
}

for app in $APPS; do
case $app in
datasette)
    fetch datasette https://github.com/simonw/datasette.git 0.65.7 f631173233e81f74fd8cce9136765fb24bf7fa4b
    venv datasette "$work/src/datasette"
    dst=$built/realapp/app-datasette
    rm -rf "$dst"
    mkdir -p "$dst" "$work/stub"
    # tests/fixtures.py берёт у pytest только декоратор fixture.
    printf 'def fixture(*a, **k):\n    return (lambda f: f) if not (a and callable(a[0])) else a[0]\n' >"$work/stub/pytest.py"
    (cd "$work/src/datasette" && PYTHONPATH=$work/stub "$work/venv-datasette/bin/python" tests/fixtures.py \
        "$dst/fixtures.db" "$dst/metadata.json" --recreate >/dev/null)
    VENV=$work/venv-datasette PY_PKGS=datasette PY_APP=$dst ROOTFS=$built/rootfs-datasette tools/py-rootfs.sh
    ;;
healthchecks)
    fetch healthchecks https://github.com/healthchecks/healthchecks.git v5.1 484ecda4c6e0ff5779ee417811d58ccfb72c9803
    # Список — requirements.txt проекта с зависимостями и uvicorn.
    venv healthchecks
    dst=$built/realapp/app-healthchecks
    rm -rf "$dst"
    mkdir -p "$dst"
    (cd "$work/src/healthchecks" && tar --exclude=.git --exclude=.github --exclude=stuff --exclude=docker -cf - .) |
        tar -C "$dst" -xf -
    cp userland/python-apps/healthchecks/*.py userland/python/serve.py "$dst/"
    (cd "$dst" && DEBUG=False SECRET_KEY=build-key "$work/venv-healthchecks/bin/python" manage.py collectstatic --noinput -v 0 &&
        DEBUG=False SECRET_KEY=build-key "$work/venv-healthchecks/bin/python" manage.py compress >/dev/null)
    # Пакеты — requirements.txt проекта (extras [argon2], [crypto] — явно) и uvicorn.
    VENV=$work/venv-healthchecks PY_APP=$dst ROOTFS=$built/rootfs-healthchecks \
        PY_PKGS="django argon2-cffi django-compressor django-stubs-ext cronsim fido2 minismtpd oncalendar psycopg pycurl pydantic pyjwt cryptography pyotp segno statsd whitenoise uvicorn" \
        tools/py-rootfs.sh
    ;;
httpbin)
    venv httpbin
    dst=$built/realapp/app-httpbin
    rm -rf "$dst"
    mkdir -p "$dst"
    VENV=$work/venv-httpbin \
        PY_PKGS="httpbin flask werkzeug jinja2 markupsafe itsdangerous click blinker brotlicffi cffi pycparser decorator six greenlet" \
        PY_APP=$dst ROOTFS=$built/rootfs-httpbin tools/py-rootfs.sh
    ;;
pypiserver)
    # passlib 1.7.4 — версия из extra [passlib] самого pypiserver (1.9.x
    # слишком свежая), pip 26.3 — последний выпуск старше 14 дней (>=26.0.1
    # требует pypiserver 2.4.3).
    venv pypiserver
    dst=$built/realapp/app-pypiserver
    rm -rf "$dst"
    mkdir -p "$dst"
    cp userland/python-apps/pypiserver/*.py "$dst/"
    VENV=$work/venv-pypiserver \
        PY_PKGS="pypiserver passlib defusedxml packaging pip" \
        PY_APP=$dst ROOTFS=$built/rootfs-pypiserver tools/py-rootfs.sh
    ;;
*) echo "неизвестное приложение $app" >&2; exit 2 ;;
esac
done
cd "$repo"
