"""Состав базы: tools/components.py ROOTFS пишет рядом файл ROOTFS.components.

Зовёт его tools/base-id.sh, последний шаг всех сценариев *-rootfs.sh. Файл
лежит вне дерева: программы его не видят, сумма базы от него не зависит.
`wsos bundle` и tools/bundle.py кладут его в раздел `components` выпуска
(manifest/src/components.rs), `wsos audit` сверяет с базой OSV.

Состав — по самим файлам, а не по тому, что сценарий собирался положить:
  - пакеты Alpine: SHA-256 файлов скачанных .apk (~/.cache/wsos) и SHA-1 из
    списка установленного в chroot Ruby;
  - пакеты Debian под FrankenPHP: SHA-256 файлов скачанных .deb;
  - пакеты Ubuntu и Debian: тот же файл в этой системе, владелец — dpkg;
  - программы на Go: список модулей внутри файла;
  - Bun, MariaDB: версия из /etc/wsos-base;
  - PHP внутри FrankenPHP: строка в самом файле;
  - пакеты Python: *.dist-info;
  - свои программы на Rust: их Cargo.lock.
Программа или библиотека (ELF), о которой ничего не известно, записывается
строкой «?»: слепое пятно видно, а не молчит. /app — не база, его состав
добавляет `wsos deploy`.

  python3 -I tools/components.py --self-test   проверка разбора без сети
"""

import base64
import glob
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CACHE = os.path.join(os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache"), "wsos")
HEADER = "components 1"
# Короче — лицензии, ссылки и заглушки: одинаковы у разных пакетов.
SMALL = 1024
# Программы на Rust из этого репозитория.
OURS = {
    "bin/wsos-tls": "userland/tls-rs/Cargo.lock",
    "bin/wsos-acme": "userland/tls-rs/Cargo.lock",
    "bin/wsos-out": "userland/tls-rs/Cargo.lock",
    "bin/native": "userland/native/Cargo.lock",
}
# Расширение PHP из userland/php: свой код на C, чужого в нём нет.
OWN = "/modules/wsos_code.so"


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def apk_files(path):
    """(исходный пакет, версия, [SHA-256 файлов]) архива .apk."""
    data, parts, pos = open(path, "rb").read(), [], 0
    while pos < len(data):
        d = zlib.decompressobj(31)
        parts.append(d.decompress(data[pos:]))
        pos = len(data) - len(d.unused_data)
    with tarfile.open(fileobj=io.BytesIO(parts[1])) as t:
        info = dict(l.split(" = ", 1) for l in t.extractfile(".PKGINFO").read().decode().splitlines() if " = " in l)
    with tarfile.open(fileobj=io.BytesIO(b"".join(parts[2:]))) as t:
        files = [t.extractfile(m).read() for m in t if m.isreg() and m.size >= SMALL]
    # Настройки пакета с кодом (openssl.cnf) кладут и туда, где самого кода нет.
    code = [f for f in files if f.startswith(b"\x7fELF")]
    return info.get("origin", info["pkgname"]), info["pkgver"], [sha256(f) for f in code or files]


def alpine_branch(script="tools/fetch-musl.sh"):
    text = open(os.path.join(ROOT, script), encoding="utf-8").read()
    return re.search(r"^ALPINE=\D*?(\d+\.\d+)", text, re.M).group(1)


def alpine():
    """Сумма файла -> компонент, по скачанным пакетам. Разбор сотни архивов
    долог, поэтому запоминается по имени, размеру и времени архива."""
    store = os.path.join(CACHE, "components-apk.json")
    try:
        known = json.load(open(store, encoding="utf-8"))
    except (OSError, ValueError):
        known = {}
    eco, out, seen = f"Alpine:v{alpine_branch()}", {}, {}
    for path in sorted(glob.glob(os.path.join(CACHE, "dl-*", "alpine", "**", "*.apk"), recursive=True)):
        st = os.stat(path)
        key = f"{path} {st.st_size} {st.st_mtime_ns}"
        seen[key] = known.get(key) or apk_files(path)
        origin, version, sums = seen[key]
        for s in sums:
            out[s] = (eco, origin, version)
    if seen != known:
        tmp = f"{store}.{os.getpid()}"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(seen, f)
        os.replace(tmp, store)
    return out


def debian():
    """Сумма файла -> компонент, по пакетам tools/fetch-frankenphp.sh."""
    script = open(os.path.join(ROOT, "tools/fetch-frankenphp.sh"), encoding="utf-8").read()
    eco = "Debian:" + re.search(r"^DEBIAN_RELEASE=(\d+)$", script, re.M).group(1)
    out = {}
    # Только закреплённые: в кэше остаются и прежние версии.
    for name in re.findall(r"([^/\s]+\.deb) [0-9a-f]{64}", script):
        path = os.path.join(CACHE, "dl-frankenphp", name)
        if not os.path.exists(path):
            continue
        fields = subprocess.run(["dpkg-deb", "-f", path, "Package", "Source", "Version"], check=True, capture_output=True, text=True).stdout
        what = deb_source(fields)
        tar = subprocess.run(["dpkg-deb", "--fsys-tarfile", path], check=True, capture_output=True).stdout
        with tarfile.open(fileobj=io.BytesIO(tar)) as t:
            for m in t:
                if m.isreg() and m.size >= SMALL and (data := t.extractfile(m).read()).startswith(b"\x7fELF"):
                    out[sha256(data)] = (eco, *what)
    return out


def deb_source(fields):
    """Исходный пакет и его версия: «Source: имя (версия)», если отличаются."""
    f = dict(l.split(": ", 1) for l in fields.splitlines())
    name, _, version = f.get("Source", f["Package"]).partition(" ")
    return name, version.strip("()") or f["Version"]


def apk_installed(text, eco):
    """Список установленного в chroot Alpine: SHA-1 файла -> компонент."""
    out = {}
    for block in text.split("\n\n"):
        f, sums, code, folder, name = {}, [], [], "", ""
        for line in block.splitlines():
            if line.startswith("Z:Q1"):
                sums.append(line[4:])
                if ".so" in name or folder.endswith("bin"):
                    code.append(line[4:])
            elif line.startswith("F:"):
                folder = line[2:]
            elif line.startswith("R:"):
                name = line[2:]
            elif line[1:2] == ":":
                f.setdefault(line[0], line[2:])
        for s in code or sums:
            out[s] = (eco, f.get("o", f["P"]), f["V"])
    return out


def chroot():
    for db in ("lib/apk/db/installed", "usr/lib/apk/db/installed"):
        path = os.path.join(CACHE, "ruby", "root", db)
        if os.path.exists(path):
            return apk_installed(open(path, encoding="utf-8").read(), f"Alpine:v{alpine_branch('tools/ruby/app.sh')}")
    return {}


def system():
    """Экосистема OSV этой системы: «Ubuntu:24.04:LTS», «Debian:12»."""
    try:
        f = dict(re.findall(r'^(\w+)="?([^"\n]*)"?$', open("/etc/os-release", encoding="utf-8").read(), re.M))
    except OSError:
        return None
    if f.get("ID") == "ubuntu":
        return f"Ubuntu:{f['VERSION_ID']}" + (":LTS" if "LTS" in f.get("VERSION", "") else "")
    return f"Debian:{f['VERSION_ID']}" if f.get("ID") == "debian" and "VERSION_ID" in f else None


def dpkg(path):
    """Исходный пакет и версия файла этой системы; None — не из пакета."""
    env = dict(os.environ, LC_ALL="C")
    # /lib — ссылка на /usr/lib: dpkg помнит одно из имён.
    names = {path, os.path.realpath(path)}
    names |= {p[4:] for p in names if p.startswith("/usr/lib")}
    for name in sorted(names):
        r = subprocess.run(["dpkg-query", "-S", name], capture_output=True, text=True, env=env)
        if r.returncode == 0:
            package = r.stdout.splitlines()[0].rsplit(": ", 1)[0].split(",")[0]
            r = subprocess.run(["dpkg-query", "-W", "-f=${source:Package} ${source:Version}", package],
                               capture_output=True, text=True, env=env)
            if r.returncode == 0:
                return tuple(r.stdout.split())
    return None


def from_system(rel, digest):
    name = os.path.basename(rel)
    for path in (f"/{rel}", f"/lib/x86_64-linux-gnu/{name}", f"/usr/lib/x86_64-linux-gnu/{name}", f"/lib64/{name}"):
        if os.path.isfile(path) and sha256(open(path, "rb").read()) == digest:
            return dpkg(path)
    return None


def go_modules(data):
    """Go и модули программы (раздел buildinfo, Go 1.18 и новее)."""
    at = data.find(b"\xff Go buildinf:")
    if at < 0 or not data[at + 15] & 2:
        return []
    pos, texts = at + 32, []
    for _ in range(2):
        size = shift = 0
        while True:
            b = data[pos]
            pos += 1
            size |= (b & 127) << shift
            shift += 7
            if b < 128:
                break
        texts.append(data[pos:pos + size])
        pos += size
    out = [("Go", "stdlib", m.group(1).decode()) for m in [re.match(rb"go(\d+[\w.]*)", texts[0])] if m]
    last = None
    # Вокруг списка — по 16 байт меток.
    for line in texts[1][16:-16].decode("utf-8", "replace").splitlines():
        f = line.split("\t")
        if f[0] in ("mod", "dep") and len(f) >= 3 and f[2] != "(devel)":
            last = len(out)
            out.append(("Go", f[1], f[2].removeprefix("v")))
        elif f[0] == "=>" and last is not None and len(f) >= 3 and f[2] != "(devel)":
            out[last] = ("Go", f[1], f[2].removeprefix("v"))
    return out


def cargo(lock):
    out = []
    for block in open(os.path.join(ROOT, lock), encoding="utf-8").read().split("[[package]]")[1:]:
        if 'source = "registry+' in block:
            out.append(("crates.io", *(re.search(rf'^{k} = "(.+)"', block, re.M).group(1) for k in ("name", "version"))))
    return out


def dist_info(root):
    out = []
    for path in glob.glob(os.path.join(root, "usr/lib/python3*/**/*.dist-info/METADATA"), recursive=True):
        head = open(path, encoding="utf-8", errors="replace").read().split("\n\n")[0]
        f = dict(re.findall(r"^(Name|Version): *(\S+)", head, re.M))
        if len(f) == 2:
            out.append(("PyPI", f["Name"], f["Version"]))
    return out


def scan(root):
    found, unknown = set(), []
    packages, installed, eco = {**alpine(), **debian()}, chroot(), system()
    runtimes = {}
    for line in open(os.path.join(root, "etc/wsos-base"), encoding="utf-8"):
        words = line.split()
        if len(words) == 3:
            runtimes[words[0]] = words[1]
    found.update(dist_info(root))
    for here, dirs, files in os.walk(root):
        if here == root:
            dirs[:] = [d for d in dirs if d != "app"]
        for name in files:
            path = os.path.join(here, name)
            rel = os.path.relpath(path, root)
            if os.path.islink(path) or os.path.getsize(path) < SMALL:
                continue
            data = open(path, "rb").read()
            digest = sha256(data)
            hit = packages.get(digest)
            if not hit and installed:
                hit = installed.get(base64.b64encode(hashlib.sha1(data).digest()).decode())
            if hit:
                found.add(hit)
                continue
            if not data.startswith(b"\x7fELF"):
                continue
            if rel.endswith(OWN):
                continue
            if rel in OURS:
                found.update(cargo(OURS[rel]))
            elif rel == "bin/bun":
                found.add(("npm", "bun", runtimes["bun"]))
            elif rel == "bin/mariadbd":
                found.add(("Bitnami", "mariadb", runtimes["mariadb"]))
            elif go := go_modules(data):
                found.update(go)
                if rel == "bin/frankenphp":
                    found.discard(next((g for g in go if g[1] == "github.com/dunglas/frankenphp"), None))
                    found.add(("Go", "github.com/dunglas/frankenphp", runtimes["frankenphp"]))
                    # OpenSSL, curl и прочее внутри статического файла версий не называют.
                    unknown.append(f"{rel}:static-libraries")
                    php = re.search(rb"PHP/(\d+\.\d+\.\d+)", data)
                    if php:
                        found.add(("Bitnami", "php", php.group(1).decode()))
                    else:
                        unknown.append(f"{rel}:php")
            elif eco and (owner := from_system(rel, digest)):
                found.add((eco, *owner))
            elif "/dist-packages/" not in f"/{rel}":
                # Библиотеки колёс Python — часть своего пакета.
                unknown.append(rel)
    return found, unknown


def text(found, unknown):
    lines = [f"base {eco} {name} {version}" for eco, name, version in sorted(found)]
    # Пробел в имени файла сломал бы строку.
    return "\n".join([HEADER, *lines, *(f"base ? {u.replace(' ', '%20')} -" for u in sorted(unknown))]) + "\n"


def self_test():
    got = apk_installed("P:libssl3\nV:3.5.0-r0\no:openssl\nF:lib\nR:libssl.so.3\nZ:Q1AAA=\nF:etc\nR:openssl.cnf\nZ:Q1CCC=\n\nP:zlib\nV:1.3-r0\nZ:Q1BBB=\n", "Alpine:v3.24")
    assert got == {"AAA=": ("Alpine:v3.24", "openssl", "3.5.0-r0"), "BBB=": ("Alpine:v3.24", "zlib", "1.3-r0")}, got
    assert deb_source("Package: libc6\nSource: glibc\nVersion: 2.41-12") == ("glibc", "2.41-12")
    assert deb_source("Package: libgcc-s1\nSource: gcc-14 (14.2.0-19)\nVersion: 1:2") == ("gcc-14", "14.2.0-19")
    mods = b"0" * 16 + b"path\tx\nmod\tx\t(devel)\ndep\tb.org/y\tv1.2.3\th1:=\ndep\tc.org/z\tv1.0.0\n=>\td.org/z\tv1.1.0\th1:=\n" + b"0" * 16
    head = b"\xff Go buildinf:\x08\x02".ljust(32, b"\0")
    data = b"\x7fELF..." + head + b"\x08go1.24.1" + bytes([len(mods) & 127 | 128, len(mods) >> 7]) + mods
    want = [("Go", "stdlib", "1.24.1"), ("Go", "b.org/y", "1.2.3"), ("Go", "d.org/z", "1.1.0")]
    assert go_modules(data) == want, go_modules(data)
    assert go_modules(b"\x7fELF") == []
    assert re.fullmatch(r"\d+\.\d+", alpine_branch()) and re.fullmatch(r"\d+\.\d+", alpine_branch("tools/ruby/app.sh"))
    for lock in set(OURS.values()):
        assert cargo(lock), lock
    assert text({("npm", "bun", "1.0.0")}, ["bin/a b"]) == f"{HEADER}\nbase npm bun 1.0.0\nbase ? bin/a%20b -\n"
    print("ok   components: разбор")


def main():
    if sys.argv[1:] == ["--self-test"]:
        return self_test()
    if len(sys.argv) != 2 or not os.path.isdir(sys.argv[1]):
        sys.exit(__doc__)
    root = sys.argv[1].rstrip("/")
    body = text(*scan(root))
    tmp = f"{root}.components.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        f.write(body)
    os.replace(tmp, f"{root}.components")


if __name__ == "__main__":
    main()
