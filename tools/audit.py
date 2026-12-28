"""Проверка состава образа по базам уязвимостей (этап 7).

  python3 tools/audit.py [--trace]

1. Крейты из файлов блокировки всего, что идёт в образ (CARGO_LOCKS), и копии
   в vendor/ (по исходной версии) — RustSec через OSV (ecosystem crates.io).
2. Пакеты Alpine из image.lock — база безопасности Alpine (secdb) через OSV
   (ecosystem Alpine:vX.Y, без репозитория). База ведётся по исходным пакетам
   (openssl, а не libssl3): имя исходного — из APKINDEX ветки.
3. Bun: последний выпуск на GitHub против закреплённого в image.lock.
4. --trace: если вышел новый Bun — скачать сборку musl (сверка с
   SHASUMS256.txt), прогнать tools/test-bun.sh в QEMU и сравнить вызовы
   (строки «syscalls used» в логах) с профилем bun манифеста: новая версия
   может требовать вызовов, которых в профиле нет — тогда обновление
   заблокирует исправление безопасности.

Принятые записи (с обоснованием, что они не касаются образа) — в
tools/audit-accepted.txt; новые записи дают код 1.

  python3 tools/audit.py --self-test   проверка разбора без сети

Наружу уходят только имена и версии пакетов (api.osv.dev), запрос индексов
Alpine (dl-cdn.alpinelinux.org) и последнего выпуска Bun (api.github.com). Код возврата: 1 — найдены
уязвимости или вызовы вне профиля, 0 — нет. Запуск раз в сутки — например,
cron: `0 6 * * * cd ~/projects/WS-OS && python3 -I tools/audit.py --trace`.

GITHUB_TOKEN — необязательный токен для api.github.com: без него лимит запросов
общий на адрес, а машины CI делят адреса с чужими заданиями. Версия Bun —
справка: не узнали её — предупреждение. Сбой OSV или Alpine — ошибка.
"""

import glob
import http.client
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UA = {"User-Agent": "wsos-audit", "Content-Type": "application/json"}


def http_json(url, body=None, token=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers=UA)
    if token:
        # При перенаправлении на другой адрес токен не уходит.
        req.add_unredirected_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def latest_bun(get=http_json):
    """Последний выпуск Bun или None, если GitHub не ответил как надо."""
    try:
        release = get("https://api.github.com/repos/oven-sh/bun/releases/latest", token=os.environ.get("GITHUB_TOKEN"))
        return release["tag_name"].removeprefix("bun-v")
    except (OSError, http.client.HTTPException, ValueError, KeyError) as e:
        print(f"  WARNING  Bun: последняя версия неизвестна, api.github.com: {e!r}")
        return None


# Рабочее пространство (в нём и httpd/), программы со своим файлом блокировки
# и ступени загрузчика.
CARGO_LOCKS = ("Cargo.lock", "userland/tls-rs/Cargo.lock", "userland/native/Cargo.lock", "userland/wasm/Cargo.lock",
               *sorted(glob.glob("vendor/bootloader/**/Cargo.lock", root_dir=ROOT, recursive=True)))


def cargo_packages():
    out = []
    for lock in CARGO_LOCKS:
        text = open(os.path.join(ROOT, lock), encoding="utf-8").read()
        for block in text.split("[[package]]")[1:]:
            name = re.search(r'^name = "(.+)"', block, re.M).group(1)
            version = re.search(r'^version = "(.+)"', block, re.M).group(1)
            if 'source = "registry+' in block and ("crates.io", name, version) not in out:
                out.append(("crates.io", name, version))
    return out


def lock_entries():
    out = {"vendor": [], "alpine": [], "bun": None}
    for line in open(os.path.join(ROOT, "image.lock"), encoding="utf-8"):
        f = line.split()
        if not f or f[0].startswith("#"):
            continue
        if f[0] == "vendor":
            out["vendor"].append(("crates.io", f[1], f[2]))
        elif f[0].startswith("alpine-"):
            branch, _, repo = f[0][len("alpine-"):].partition("-")
            out["alpine"].append((branch, repo or "main", f[1], f[2]))
        elif f[0] == "bun":
            out["bun"] = f[1]
    return out


def origins(index):
    """APKINDEX: двоичный пакет -> исходный."""
    out = {}
    for block in index.split("\n\n"):
        f = dict(line.split(":", 1) for line in block.splitlines() if line[1:2] == ":")
        if "P" in f:
            out[f["P"]] = f.get("o", f["P"])
    return out


def alpine_index(branch, repo):
    url = f"https://dl-cdn.alpinelinux.org/alpine/{branch}/{repo}/x86_64/APKINDEX.tar.gz"
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
        # Подпись и сам индекс — два сжатых потока подряд.
        with tarfile.open(fileobj=io.BytesIO(r.read()), mode="r:gz", ignore_zeros=True) as t:
            return t.extractfile("APKINDEX").read().decode()


def alpine_sources(packages, index=alpine_index):
    """(ветка, репозиторий, пакет, версия) -> (экосистема OSV, исходный пакет, версия)."""
    known, out = {}, []
    for branch, repo, name, version in packages:
        if (branch, repo) not in known:
            known[branch, repo] = origins(index(branch, repo))
        source = known[branch, repo].get(name)
        if source is None:
            print(f"  WARNING  {name}: пакета нет в {branch}/{repo}, исходный неизвестен — запрос по его имени")
            source = name
        entry = (f"Alpine:{branch}", source, version)
        if entry not in out:
            out.append(entry)
    return out


def self_test():
    index = "C:Q1\nP:libssl3\nV:3.5.10-r0\no:openssl\n\nC:Q1\nP:zlib\nV:1.4-r0\n\n"
    got = alpine_sources([("v3.24", "main", "libssl3", "3.5.10-r0"), ("v3.24", "community", "zlib", "1.4-r0")],
                         lambda branch, repo: index)
    assert got == [("Alpine:v3.24", "openssl", "3.5.10-r0"), ("Alpine:v3.24", "zlib", "1.4-r0")], got
    lock = lock_entries()
    assert {r for _, r, _, _ in lock["alpine"]} == {"main", "community"} and lock["bun"] and lock["vendor"]
    assert all(re.fullmatch(r"v\d+\.\d+", b) for b, _, _, _ in lock["alpine"])
    crates = {name for _, name, _ in cargo_packages()}
    assert {"rustls", "x86_64", "bootloader_api"} <= crates, "не все файлы блокировки прочитаны"

    def refuse(url, token=None):
        raise urllib.error.HTTPError(url, 403, "rate limit exceeded", None, None)
    assert latest_bun(refuse) is None
    assert latest_bun(lambda url, token=None: {"tag_name": "bun-v1.2.3"}) == "1.2.3"
    print(f"ok   audit: крейтов {len(crates)}, пакетов Alpine {len(lock['alpine'])}, файлов блокировки {len(CARGO_LOCKS)}")


def osv(packages):
    """Уязвимости по списку (ecosystem, имя, версия): {(…): [id, …]}."""
    found = {}
    for i in range(0, len(packages), 500):
        chunk = packages[i:i + 500]
        q = {"queries": [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in chunk]}
        left = list(zip(chunk, q["queries"]))
        # Длинный ответ приходит страницами, короткий — не «чисто».
        for _ in range(50):
            res = http_json("https://api.osv.dev/v1/querybatch", {"queries": [one for _, one in left]})
            results = res.get("results", [])
            if len(results) != len(left):
                raise RuntimeError(f"api.osv.dev: {len(results)} ответов на {len(left)} вопросов")
            more = []
            for (pkg, one), r in zip(left, results):
                ids = [v["id"] for v in r.get("vulns", [])]
                if ids:
                    found.setdefault(pkg, []).extend(ids)
                if r.get("next_page_token"):
                    more.append((pkg, {**one, "page_token": r["next_page_token"]}))
            left = more
            if not left:
                break
        else:
            raise RuntimeError("api.osv.dev: ответ не кончается")
    return found


def summary(vid):
    try:
        v = http_json(f"https://api.osv.dev/v1/vulns/{vid}")
        return v.get("summary") or v.get("details", "")[:100]
    except Exception:
        return ""


def trace_bun(version):
    """Сборка musl новой версии, test-bun.sh в QEMU, вызовы против профиля."""
    cache = os.path.join(os.environ.get("XDG_CACHE_HOME", os.path.expanduser("~/.cache")), "wsos", f"bun-next-{version}")
    os.makedirs(cache, exist_ok=True)
    base = f"https://github.com/oven-sh/bun/releases/download/bun-v{version}"
    zip_path = os.path.join(cache, "bun-linux-x64-musl.zip")
    for name, path in (("bun-linux-x64-musl.zip", zip_path), ("SHASUMS256.txt", os.path.join(cache, "SHASUMS256.txt"))):
        urllib.request.urlretrieve(f"{base}/{name}", path)
    want = next(l.split()[0] for l in open(os.path.join(cache, "SHASUMS256.txt"), encoding="utf-8") if l.strip().endswith(" bun-linux-x64-musl.zip"))
    got = subprocess.run(["sha256sum", zip_path], capture_output=True, text=True, check=True).stdout.split()[0]
    if want != got:
        print(f"bun {version}: SHA-256 не совпадает с SHASUMS256.txt")
        return False
    subprocess.run([sys.executable, "-I", "-m", "zipfile", "-e", zip_path, cache], check=True)
    bun = os.path.join(cache, "bun-linux-x64-musl", "bun")
    os.chmod(bun, 0o755)
    env = dict(os.environ, BUN=bun)
    r = subprocess.run(["tools/test-bun.sh"], cwd=ROOT, env=env, capture_output=True, text=True)
    print(f"bun {version}: tools/test-bun.sh — код {r.returncode}")
    for line in r.stdout.splitlines():
        if line.startswith(("ok", "FAIL")):
            print("   ", line)
    used = set()
    out = os.path.join(ROOT, "out")
    for f in os.listdir(out):
        if f.startswith("test-bun") and f.endswith(".log"):
            for m in re.finditer(r"bun\[\d+\]: syscalls used: ([\d ]+)", open(os.path.join(out, f), encoding="utf-8", errors="replace").read()):
                used.update(int(x) for x in m.group(1).split())
    prof = subprocess.run(["cargo", "run", "-q", "-p", "wsos-manifest", "--example", "profile", "--", "bun"],
                          cwd=ROOT, capture_output=True, text=True, check=True).stdout.split()
    outside = sorted(used - {int(x) for x in prof})
    if outside:
        print(f"bun {version}: вызовы вне профиля bun: {outside} — дополнить профиль (manifest/src/profile.rs) после допуска")
    return r.returncode == 0 and not outside


def accepted():
    """Пары (ID, пакет) из tools/audit-accepted.txt (принятые с обоснованием):
    запись принимается только для того пакета, для которого её разобрали
    (аудит 2026-12-17, P2-M5)."""
    ok = set()
    for line in open(os.path.join(ROOT, "tools", "audit-accepted.txt"), encoding="utf-8"):
        if line.strip() and not line.startswith("#"):
            vid, name = line.split()[:2]
            ok.add((vid, name))
    return ok


def main():
    if "--self-test" in sys.argv:
        return self_test()
    trace = "--trace" in sys.argv
    lock = lock_entries()
    alpine = alpine_sources(lock["alpine"])
    ok_ids = accepted()
    bad = False
    crates = cargo_packages() + lock["vendor"]
    found = osv(crates + alpine)
    new = sum(1 for (_, name, _), ids in found.items() for v in ids if (v, name) not in ok_ids)
    print(f"крейтов {len(crates)}, исходных пакетов Alpine {len(alpine)}: записей {sum(map(len, found.values()))}, новых {new}")
    for (eco, name, ver), ids in sorted(found.items()):
        for vid in ids:
            if (vid, name) in ok_ids:
                print(f"  принята  {eco} {name} {ver}: {vid}")
            else:
                bad = True
                print(f"  НОВАЯ    {eco} {name} {ver}: {vid} {summary(vid)}")
    stale = sorted(ok_ids - {(v, name) for (_, name, _), ids in found.items() for v in ids})
    for vid, name in stale:
        print(f"  устарела {name}: {vid} — записи больше нет, убрать из tools/audit-accepted.txt")
    latest = latest_bun()
    if latest is None:
        # Просили трассу новой версии, а её не было: это не «чисто».
        bad |= trace
    elif latest != lock["bun"]:
        print(f"Bun: вышел {latest}, в образе {lock['bun']}")
        if trace:
            bad |= not trace_bun(latest)
    else:
        print(f"Bun: {latest} — последний")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
