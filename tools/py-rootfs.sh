#!/usr/bin/env bash
# Собирает rootfs с CPython для слоя Linux (этап 12):
# интерпретатор и библиотеки glibc этой Linux-системы (как Bun с LIBC=glibc),
# стандартная библиотека без тестов, IDLE, tkinter и прочего, что программе
# на сервере не нужно; пакеты — из окружения VENV с зависимостями; всё в
# байт-коде заранее (rootfs лежит в памяти: исходники стандартной библиотеки
# и пакетов не кладутся, у приложения — кладутся). userland/python — в /app,
# статика Django собирается здесь же (`collectstatic`).
# Печатает путь к каталогу; код 3, если нет интерпретатора или окружения.
#   PY       интерпретатор, по умолчанию /usr/bin/python3.12; версия должна
#            совпадать с окружением VENV
#   VENV     окружение с пакетами (tools/pylibs-trace.sh, requirements.lock),
#            по умолчанию ~/.cache/wsos/pylibs/venv
#   PY_PKGS  дистрибутивы (с зависимостями), по умолчанию — набор теста
#            tools/test-python.sh; пустая строка — без пакетов, VENV не нужно
#   TLS_BIN  терминатор TLS — как у tools/bun-rootfs.sh
#   PY_APP   каталог приложения для /app, по умолчанию userland/python; если
#            в нём есть djapp/manage.py — собирается статика Django
#   ROOTFS   каталог, по умолчанию $WSOS_TARGET_DIR/rootfs-python (пересоздаётся)
#   PY_SOURCES=1  класть и исходники (трассировки со строками кода)
set -euo pipefail
cd "$(dirname "$0")/.."
cache=${XDG_CACHE_HOME:-$HOME/.cache}/wsos
built=${WSOS_TARGET_DIR:-$cache/target}
PY=${PY:-/usr/bin/python3.12}
VENV=${VENV:-$cache/pylibs/venv}
rootfs=${ROOTFS:-$built/rootfs-python}
PY_PKGS=${PY_PKGS-fastapi uvicorn uvloop httptools python-multipart django whitenoise sqlalchemy orjson msgspec cryptography bcrypt argon2-cffi pyjwt}
[[ -x $PY ]] || { echo "нет $PY" >&2; exit 3; }
[[ -n $PY_PKGS ]] || VENV=
[[ -z $VENV || -x $VENV/bin/python ]] || { echo "нет окружения $VENV (tools/pylibs-trace.sh)" >&2; exit 3; }
ver=$("$PY" -c 'import sys; print(f"{sys.version_info[0]}.{sys.version_info[1]}")')
if [[ -n $VENV ]]; then
    venv_ver=$("$VENV/bin/python" -c 'import sys; print(f"{sys.version_info[0]}.{sys.version_info[1]}")')
    [[ $ver == "$venv_ver" ]] || { echo "версии $PY ($ver) и $VENV ($venv_ver) разные" >&2; exit 3; }
    site=$("$VENV/bin/python" -I -c 'import sysconfig; print(sysconfig.get_path("purelib"))')
fi
stdlib=$("$PY" -I -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')
dynload=$("$PY" -I -c 'import sysconfig; print(sysconfig.get_path("platstdlib"))')/lib-dynload

rm -rf "$rootfs"
mkdir -p "$rootfs/usr/bin" "$rootfs/usr/lib/python$ver" "$rootfs/usr/lib/python3/dist-packages" \
    "$rootfs/lib/x86_64-linux-gnu" "$rootfs/lib64" "$rootfs/etc" "$rootfs/app" "$rootfs/tmp"
cp -L "$PY" "$rootfs/usr/bin/python$ver"
ln -s "python$ver" "$rootfs/usr/bin/python3"

# Стандартная библиотека: без тестов, графики, IDLE, установщиков и
# модулей, которые запускают программы или нужны только разработчику.
tar -C "$stdlib" -cf - \
    --exclude=__pycache__ --exclude='./test' --exclude='./idlelib' --exclude='./tkinter' \
    --exclude='./turtledemo' --exclude='./turtle.py' --exclude='./ensurepip' --exclude='./lib2to3' \
    --exclude='./pydoc_data' --exclude='./venv' --exclude='./config-*' --exclude='./site-packages' \
    --exclude='./dist-packages' --exclude='./lib-dynload' --exclude='*/tests' --exclude='*/idle_test' . |
    tar -C "$rootfs/usr/lib/python$ver" -xf -
mkdir -p "$rootfs/usr/lib/python$ver/lib-dynload"
for so in "$dynload"/*.so; do
    case $(basename "$so") in _tkinter* | _test* | xxlimited* | _xxtest*) continue ;; esac
    cp -L "$so" "$rootfs/usr/lib/python$ver/lib-dynload/"
done

# Пакеты: файлы дистрибутивов из RECORD с зависимостями (маркеры — по
# этой системе, extras не берутся). Переводы (.po, .mo) не нужны.
[[ -z $VENV ]] || "$VENV/bin/python" -I - "$site" "$rootfs/usr/lib/python3/dist-packages" $PY_PKGS <<'PY'
import importlib.metadata as md, os, shutil, sys
try:
    from packaging.requirements import Requirement
except ImportError:  # окружение без packaging: копия внутри pip
    from pip._vendor.packaging.requirements import Requirement
site, dst, want = sys.argv[1], sys.argv[2], sys.argv[3:]
seen, queue = {}, list(want)
while queue:
    name = queue.pop()
    key = name.lower().replace("_", "-")
    if key in seen:
        continue
    dist = md.distribution(name)
    seen[key] = dist
    for r in dist.requires or []:
        req = Requirement(r)
        if req.marker is None or req.marker.evaluate({"extra": ""}):
            queue.append(req.name)
n = size = 0
site_real, dst_real = os.path.realpath(site), os.path.realpath(dst)
def inside(root, path):
    return os.path.commonpath([root, os.path.realpath(path)]) == root
for dist in seen.values():
    for f in dist.files or []:
        rel = str(f)
        if rel.startswith(("..", "/")) or os.path.isabs(rel) or rel.endswith((".po", ".mo", ".pyi")) or "__pycache__" in rel:
            continue
        parts = rel.replace("\\", "/").split("/")
        if any(part in ("", ".", "..") for part in parts):
            continue
        src = os.path.join(site, rel)
        if not os.path.isfile(src) or not inside(site_real, src):
            continue
        out = os.path.join(dst, rel)
        if not inside(dst_real, out):
            continue
        os.makedirs(os.path.dirname(out), exist_ok=True)
        shutil.copy2(src, out)
        n += 1
        size += os.path.getsize(src)
print(f"packages: {len(seen)} ({', '.join(sorted(seen))}), {n} files, {size >> 20} MiB", file=sys.stderr)
PY

# Приложение (по умолчанию — приложения теста) и статика Django.
cp -r "${PY_APP:-userland/python}/." "$rootfs/app/"
find "$rootfs/app" -name __pycache__ -prune -exec rm -rf {} +
if [[ -n $VENV && -f $rootfs/app/djapp/manage.py ]]; then
    data_dir=$(mktemp -d)
    trap 'rm -rf -- "$data_dir"' EXIT
    (cd "$rootfs/app/djapp" && DATA_DIR=$data_dir PYTHONDONTWRITEBYTECODE=1 \
        "$VENV/bin/python" -I manage.py collectstatic --noinput -v 0)
fi

# Байт-код заранее: без проверки времени исходника (rootfs не меняется).
# Стандартная библиотека и пакеты — без исходников (.pyc рядом с модулем).
if [[ ${PY_SOURCES:-0} == 1 ]]; then
    "$PY" -I -m compileall -q -j0 -s "$rootfs" -p / --invalidation-mode unchecked-hash \
        "$rootfs/usr/lib/python$ver" "$rootfs/usr/lib/python3/dist-packages" >/dev/null || true
else
    "$PY" -I -m compileall -q -j0 -s "$rootfs" -p / -b "$rootfs/usr/lib/python$ver" "$rootfs/usr/lib/python3/dist-packages" >/dev/null || true
    find "$rootfs/usr/lib/python$ver" "$rootfs/usr/lib/python3/dist-packages" -name '*.py' -delete
fi
"$PY" -I -m compileall -q -j0 -s "$rootfs" -p / --invalidation-mode unchecked-hash "$rootfs/app" >/dev/null

# Библиотеки glibc для интерпретатора и всех расширений (ldd); свои
# библиотеки колёс (cryptography, Pillow) лежат рядом с ними и уже есть.
find "$rootfs/usr" \( -name '*.so' -o -name '*.so.*' -o -name "python$ver" \) -type f |
    while read -r f; do ldd "$f" 2>/dev/null || true; done |
    awk '$2 == "=>" && $3 ~ /^\// { print $3 } $1 ~ /^\// { print $1 }' | sort -u |
    while read -r lib; do
        case $lib in "$rootfs"/* | */dist-packages/* | */site-packages/*) continue ;; esac
        [[ -e $rootfs/lib/x86_64-linux-gnu/$(basename "$lib") ]] || cp -L "$lib" "$rootfs/lib/x86_64-linux-gnu/"
    done
# Колёса приложения (pydantic-core, grpcio, lxml) несут не всё: эти библиотеки
# по правилам manylinux даёт система, даже пустые заглушки glibc.
for lib in libgcc_s.so.1 libstdc++.so.6 libm.so.6 libdl.so.2 librt.so.1 libpthread.so.0 libutil.so.1 libresolv.so.2 libz.so.1; do
    [[ -e $rootfs/lib/x86_64-linux-gnu/$lib ]] || cp -L "/lib/x86_64-linux-gnu/$lib" "$rootfs/lib/x86_64-linux-gnu/"
done
cp -L /lib64/ld-linux-x86-64.so.2 "$rootfs/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"
ln -sf /lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 "$rootfs/lib64/ld-linux-x86-64.so.2"
if [[ -n ${TLS_BIN:-} ]]; then
    mkdir -p "$rootfs/bin"
    for bin in wsos-tls wsos-acme wsos-out; do
        cp "$(dirname "$TLS_BIN")/$bin" "$rootfs/bin/$bin"
    done
fi
# База часовых поясов: без неё даже ZoneInfo("UTC") падает (Healthchecks).
tools/zoneinfo.sh "$rootfs"
printf 'Hello from the WS-OS Python rootfs!\n' >"$rootfs/etc/motd"
tools/base-id.sh "$rootfs"
echo "$rootfs"
