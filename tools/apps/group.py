#!/usr/bin/env python3
"""Прогон группы сервисов на стенде tools/hetzner-apps.sh; выполняется на его
сервере со службами.

  group.py build  ГРУППА [--old] [ИМЯ…]   собрать файлы сервисов (--old — прежние версии)
  group.py deploy ГРУППА [--old] [--live] [--public] [--only ИМЯ,…] [--without ИМЯ,…]
                                           выпуск на машину WS-OS; --public — вариант T
  group.py run    ГРУППА [--only …] [--steps …]   сценарии и сбои; итог — results.jsonl
  group.py fresh  ГРУППА                   очистить внешние базы группы
  group.py rollback ГРУППА                 вернуть прежний выпуск с перезагрузкой
  group.py trace  ГРУППА [--only …]        те же программы и основной сценарий здесь, под strace:
                                           какие вызовы не входят в профиль
  group.py cycle  ГРУППА [--from ШАГ] [--without …]   всё по порядку: прежние версии и сбои,
                                           обновление на ходу, откат, снова новые, вариант T
  group.py show   ГРУППА                   манифест группы
  group.py host   ГРУППА --only ИМЯ --variant l|p   сервис на этой машине Linux за nginx:
                                           те же файлы, база и окружение; до сигнала
  group.py bench  ГРУППА --only ИМЯ --variant l|p --label СЛОВО   скорость чтения записи,
                                           итог — bench.jsonl. Адрес машины — APPS_SUT

Рецепт сервиса — recipes/ИМЯ.py, класс Recipe(App). Вариант l — данные на
машине WS-OS, p — внешние база и очередь; обе программы запускают один код.
Программы получают внешние порты с 3001 с шагом 5. У групп PHP наружу смотрит порт 80:
каждый вариант — сайт ИМЯ-ВАРИАНТ.apps.test, файлы сайта отдаёт входная точка.

Шаги run: main — установка и основной сценарий; restart — перезапуск каждой
программы; services — перезапуск баз; cut — обрыв до баз на 30 с; long — на
5 минут; reset — сброс питания; denied — отказы защиты в логе. Во время сбоев
в каждый сервис идёт запись; подтверждённая запись не должна пропасть.
"""
import contextlib, copy, socket
import argparse, concurrent.futures as cf, fcntl, hashlib, http.cookiejar, importlib.util, inspect, json, os, pathlib, re, shutil
import subprocess, sys, threading, time, traceback, urllib.error, urllib.parse, urllib.request

HERE = pathlib.Path(__file__).resolve().parent
WORK = pathlib.Path(os.environ.get("APPS_WORK", "/srv/apps"))
REPO = HERE.parent.parent
SUT, DB, NAME = os.environ.get("APPS_SUT", "10.78.1.10"), "10.78.1.20", "db.apps.test"
DOMAIN = "apps.test"
PORTS = {"pg": 5432, "mariadb": 3306, "mysql": 3307, "valkey": 6379, "rabbit": 5672, "mongo": 27017,
         "opensearch": 9200, "elastic": 9201, "smtp": 1025}
TLS_PORTS = {"valkey": 6380, "rabbit": 5671}
PINS = HERE / "pins.txt"
GROUPS = {
    "go": "grafana mattermost pocketbase miniflux listmonk vikunja gotify memos navidrome filebrowser authelia gitea",
    "js": "next nuxt svelte remix astro express nest fastify hono elysia",
    "js2": "ghost wikijs hedgedoc etherpad kuma nodered nodebb umami actual",
    "py": "django wagtail healthchecks datasette fastapi flask mealie pypi",
    "native": "vaultwarden meilisearch lemmy petclinic aspnet",
    "js3": "directus outline strapi payload medusa",
    "js4": "n8n rocket",
    "js5": "calcom",
    "py2": "netbox saleor pretix",
    "py3": "baserow paperless openwebui labelstudio",
    "ruby": "rails redmine",
    "ruby2": "discourse mastodon chatwoot zammad",
    "php5": "ninja akaunting shopware magento",
    "php4": "espocrm dolibarr suitecrm mautic",
    "php3": "nextcloud matomo laravel symfony freescout kanboard freshrss firefly wallabag",
    "php2": "mediawiki moodle prestashop opencart modx statamic craft osticket limesurvey",
    "php6": "snipeit glpi",
    "php7": "bitrix",
    "js6": "docmost infisical",
    "py4": "homeassistant",
    "obs": "prometheus victoriametrics loki tempo jaeger openbao pocketid beszel syncthing adguard",
    "php1": "wordpress woocommerce joomla drupal phpbb flarum bookstack grav dokuwiki",
}


def lookup(host, *rest, at=socket.getaddrinfo, **more):
    """Имена сайтов — на машину WS-OS: сервер стенда своего DNS не спрашивает."""
    return at(SUT if isinstance(host, str) and host.endswith("." + DOMAIN) and host != NAME else host, *rest, **more)


socket.getaddrinfo = lookup


def password():
    return re.search(r"^PASSWORD=(.*)$", pathlib.Path("/srv/stand/.env").read_text(), re.M)[1]


# ---- Сборка -----------------------------------------------------------------

pin_lock = threading.Lock()


def pinned(what, digest):
    """Первая загрузка записывает сумму в pins.txt, следующие — сверяют."""
    with pin_lock:
        have = dict(line.split() for line in PINS.read_text().splitlines()) if PINS.exists() else {}
        if have.setdefault(what, digest) != digest:
            raise SystemExit(f"сумма изменилась: {what}")
        PINS.write_text("".join(f"{k} {v}\n" for k, v in sorted(have.items())))


class Build:
    """Помощники рецепта: загрузка, распаковка, файлы из образов Docker."""

    def __init__(self, app, version):
        self.v, self.out = version, WORK / "files" / app.name / version
        self.tmp = WORK / "tmp" / f"{app.name}-{version}"

    def sh(self, command, **env):
        r = subprocess.run(["bash", "-euo", "pipefail", "-c", command], cwd=self.tmp, text=True, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, env={**os.environ, "OUT": str(self.out), "V": self.v, "PS1": "", **env})
        if r.returncode:
            raise RuntimeError(f"{command[:80]}…: {r.stdout[-1500:]}")
        return r.stdout

    def fetch(self, url, name=None):
        cache = WORK / "dl" / hashlib.sha256(url.encode()).hexdigest()[:24]
        cache.parent.mkdir(parents=True, exist_ok=True)
        if not cache.exists():
            self.sh(f"curl -sSfL --retry 3 --proto '=https' -o '{cache}.part' '{url}' && mv '{cache}.part' '{cache}'")
        with cache.open("rb") as f:
            pinned(url, "sha256:" + hashlib.file_digest(f, "sha256").hexdigest())
        to = self.tmp / (name or url.rsplit("/", 1)[1].split("?")[0])
        shutil.copyfile(cache, to)
        return to.name

    def unpack(self, url, to="$OUT", strip=0):
        name = self.fetch(url)
        if name.endswith(".zip"):
            self.sh(f"unzip -qo '{name}' -d {to}")
        else:
            self.sh(f"mkdir -p {to} && tar -xf '{name}' -C {to} --strip-components={strip}")

    def image(self, ref, *paths):
        """Файлы образа Docker: пары «путь в образе», «путь в $OUT»."""
        self.sh(f"docker image inspect '{ref}' >/dev/null 2>&1 || docker pull -q '{ref}'")
        pinned("docker:" + ref, self.sh(f"docker image inspect -f '{{{{index .RepoDigests 0}}}}' '{ref}'").strip().split("@")[1])
        copies = "; ".join(f"mkdir -p \"$(dirname \"$OUT/{b}\")\"; docker cp -qL $c:'{a}' \"$OUT/{b}\"" for a, b in paths)
        self.sh(f"c=$(docker create '{ref}'); trap 'docker rm $c >/dev/null' EXIT; {copies}")


def stamp_of(app):
    """Отпечаток сборки: правка сценария пересборки не требует."""
    skip = {"usual", "names", "memory", "alone", "setup", "main", "write", "has", "programs", "env", "form", "token", "rpc", "login", "hash"}
    parts = []
    for c in type(app).__mro__:
        for k, x in sorted(vars(c).items()):
            if k in skip or k.startswith("__") or c in (App, object):
                continue
            parts.append(inspect.getsource(x) if inspect.isfunction(x) else f"{k}={x!r}")
        if c is not object and c is not App:
            parts += [x if isinstance(x, str) else repr(x) for k, x in sorted(vars(sys.modules[c.__module__]).items()) if k.isupper() and isinstance(x, (str, dict, tuple))]
    return hashlib.sha256("\n".join(parts).encode()).hexdigest()


def build(app, version, force=False):
    b = Build(app, version)
    # Два прогона сразу не собирают один каталог.
    b.out.parent.mkdir(parents=True, exist_ok=True)
    with open(b.out.parent / f".{version}.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        return build_locked(b, app, version, force)


def build_locked(b, app, version, force):
    done = b.out / ".done"
    stamp = stamp_of(app)
    if not force and done.exists() and done.read_text() == stamp:
        return "готово"
    for d in (b.out, b.tmp):
        shutil.rmtree(d, ignore_errors=True)
        d.mkdir(parents=True)
    app.build(b)
    shutil.rmtree(b.tmp, ignore_errors=True)
    done.write_text(stamp)
    return subprocess.run(["du", "-sh", b.out], capture_output=True, text=True).stdout.split()[0]


def build_all(names, force=False):
    def one(name):
        app = load(name)
        for version in dict.fromkeys(app.versions):
            try:
                size = build(app, version, force)
                if size != "готово":
                    print(f"{name} {version}: {size}", flush=True)
            except Exception as e:
                print(f"FAIL {name} {version}: {short(e)}", flush=True)
    with cf.ThreadPoolExecutor(6) as pool:
        list(pool.map(one, names))


# ---- Рецепт -----------------------------------------------------------------

class Http:
    """Клиент одного пользователя: куки, JSON и формы; перенаправления — по желанию."""

    def __init__(self, base, headers=None):
        self.base, self.headers = base, dict(headers or {})
        self.jar = http.cookiejar.CookieJar(http.cookiejar.DefaultCookiePolicy(rfc2965=True))
        self.last = None  # последний GET: адрес и заголовки, для bench
        self.open = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar)).open

    def __call__(self, method, path, json_=None, form=None, raw=None, headers=None, ok=(200, 201, 202, 204), timeout=20, files=None):
        h, body = {**self.headers, **(headers or {})}, raw
        if json_ is not None:
            body, h["Content-Type"] = json.dumps(json_).encode(), "application/json"
        elif files is not None:
            edge = "----apps" + os.urandom(8).hex()
            parts = [f'--{edge}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode() for k, v in (form or {}).items()]
            for k, (fname, data, kind) in files.items():
                parts.append(f'--{edge}\r\nContent-Disposition: form-data; name="{k}"; filename="{fname}"\r\nContent-Type: {kind}\r\n\r\n'.encode() + data + b"\r\n")
            body, h["Content-Type"] = b"".join(parts) + f"--{edge}--\r\n".encode(), f"multipart/form-data; boundary={edge}"
        elif form is not None:
            body, h["Content-Type"] = urllib.parse.urlencode(form, doseq=True).encode(), "application/x-www-form-urlencoded"
        url = path if path.startswith("http") else self.base + path
        request = urllib.request.Request(url, data=body, headers=h, method=method)
        if method == "GET":
            self.last = request
        for attempt in range(4):
            try:
                with self.open(request, timeout=timeout) as r:
                    a = Answer(r.status, r.read(), r.headers, r.url)
            except urllib.error.HTTPError as e:
                a = Answer(e.code, e.read(), e.headers, e.url or url)
            # Весь прогон идёт с одного адреса, а входная точка считает запросы
            # с адреса: её 429 — не ответ сервиса.
            if a.status != 429 or attempt == 3 or 429 in (ok or ()):
                break
            wait = a.headers.get("Retry-After", "1")
            time.sleep(min(int(wait) if wait.isdigit() else 1, 10))
        if ok and a.status not in ok:
            moved = "" if a.url == url else f" (после {a.url})"
            raise Failed(f"{method} {path}{moved}: {a.status} {a.plain[:300]}")
        return a


class Answer:
    def __init__(self, status, body, headers, url):
        self.status, self.body, self.headers, self.url = status, body, headers, url
        self.text = body.decode("utf-8", "replace")

    @property
    def json(self):
        return json.loads(self.text)

    @property
    def plain(self):
        """Текст страницы без разметки — для сообщений об ошибке."""
        return re.sub(r"\s+", " ", re.sub(r"(?s)<(script|style|head)\b.*?</\1>|<[^>]*>", " ", self.text)).strip()

    def find(self, pattern):
        m = re.search(pattern, self.text, re.S)
        if not m:
            raise Failed(f"{self.url}: нет «{pattern}»: {self.plain[:300]}")
        return m[1]


class Failed(Exception):
    pass


class App:
    """Рецепт. versions — (прежняя, новая); services — что нужно варианту p."""
    name = file = ""
    profile = "go"
    versions = ("", "")
    services = ()
    variants = ("l", "p")
    static = ""     # каталог файлов сайта в сборке: их отдаёт входная точка по имени ИМЯ-ВАРИАНТ.apps.test
    public = False  # есть ли вариант T; без него сервис и на шаге public идёт частной сетью
    alone = False   # базу варианта l открывает только один процесс: при живой замене прежний останавливается первым
    dns = False     # сервису нужны имена и без варианта T
    # Подтверждает запись после fsync. False — сброс питания отнимает последние
    # секунды, "last" — одну последнюю запись: SQLite с журналом DELETE не
    # синхронизирует каталог после его удаления (это режим EXTRA).
    synced = True
    usual = ""      # отказы в логе, которые сервису не мешают: образец

    # Сборка: файлы — в b.out, в выпуске это /app/ИМЯ.
    # Скорость мерить без кук: сеанс у сервиса под блокировкой, и запросы одного
    # посетителя стоят в очереди друг за другом.
    guest = False

    def build(self, b): ...

    # {путь: каталог внутри static} — файлы, у которых адрес не совпадает с именем.
    def locations(self, code):
        return {}

    # {суффикс: ключи манифеста}; "" — сама программа, она получает порт
    # {PORT}. Ключ job = True — задание. env — словарь.
    def programs(self, v): ...

    # Сценарий: s — состояние варианта: s.http, s.url, s.v, s.db, свои поля.
    def setup(self, s): ...
    def main(self, s): ...
    # Запись с меткой и её проверка: этим идёт нагрузка во время сбоев.
    def write(self, s, mark): ...
    def has(self, s, mark): ...


class Target:
    """Куда подключаться варианту p: частный адрес или имя с TLS."""

    def __init__(self, public):
        self.public, self.host, self.pw = public, NAME if public else DB, password()

    def port(self, service):
        return TLS_PORTS.get(service, PORTS[service]) if self.public else PORTS[service]

    def rule(self, service):
        # Почта и поиск — без TLS, поэтому всегда частной сетью.
        if self.public and service in ("pg", "mariadb", "mysql", "valkey", "rabbit"):
            return f"{NAME}:{self.port(service)}"
        return f"{DB}:{PORTS[service]}@private"


def load(name):
    # Рецепт с именем пакета Python назван с «_»: иначе он закрыл бы сам пакет.
    path = next(p for p in (HERE / "recipes" / f"{name}.py", HERE / "recipes" / f"{name}_.py") if p.exists())
    spec = importlib.util.spec_from_file_location("recipe_" + name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    sys.modules.setdefault("group", sys.modules[__name__])
    sys.path[:0] = [str(HERE / "recipes")] if str(HERE / "recipes") not in sys.path else []
    spec.loader.exec_module(module)
    app = module.Recipe()
    app.name, app.file = name, str(path)
    return app


# ---- Манифест и выпуск --------------------------------------------------------

def toml(value):
    if isinstance(value, bool):
        return str(value).lower()
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(toml(v) for v in value) + "]"
    return str(value) if isinstance(value, int) else json.dumps(value, ensure_ascii=False)


def layout(group):
    """Порты и номера баз Valkey — по месту в группе, одинаковые у всех выпусков."""
    port, out = 3001, {}
    for n, name in enumerate(GROUPS[group].split()):
        app = load(name)
        app.target = None
        for v in app.variants:
            out[name, v] = (app, port, n * 2 + 1)
            port += 5  # экземпляр i слушает порт + i
    return out


def site(app, v, port):
    """Адрес сервиса. С секцией server порты программ наружу не выходят, поэтому
    у группы с файлами сайта имена есть у всех."""
    return f"http://{app.name}-{v}.{DOMAIN}" if app.static else f"http://{SUT}:{port}"


def server(app, v, code):
    """Секция server сервиса и его location."""
    here, name = f"/app/{app.name}/{app.static}", f"{app.name}-{v}"
    text = f'[server.{name}]\nserver_name = ["{name}.{DOMAIN}"]\nroot = "{here}"\ntry_files = "$uri @{name}"\n'
    for n, (path, to) in enumerate(app.locations(code).items()):
        text += f'\n[location.{name}-{n}]\nserver = "{name}"\npath = "{path}"\nalias = "{here}/{to}"\ntry_files = "$uri @{name}"\n'
    return text


# База вариантов l: одна на группу. Пользователи — из init.sql выпуска.
MARIADB = """
[job.mariadb-seed]
data = "mariadb"
command = ["/bin/php", "/app/mariadb/seed.php"]
profile = "php"
noexec = true
file_locks = true
before = "mariadb"

[program.mariadb]
command = ["/bin/mariadbd", "--defaults-file=/app/mariadb/my.cnf", "--basedir=/", "--lc-messages-dir=/share", "--character-sets-dir=/share/charsets", "--datadir=/data/mysql", "--tmpdir=/tmp", "--port=3306", "--user=root", "--pid-file=/tmp/mariadbd.pid", "--init-file=/app/mariadb/init.sql"]
profile = "mariadb"
noexec = true
code = ["/app/mariadb"]
file_locks = true
listen = ["3306"]
memory_mib = 1536
threads = 160
data_files = 20000
"""


def local_mariadb(apps):
    return any(load(n).profile == "php" and "mariadb" in load(n).services and "l" in load(n).variants for n in apps)


def shared_mariadb(release, apps):
    """Настройки, засев и пользователи общей базы — в выпуск."""
    shutil.copytree(WORK / "shared/mariadb", release / "mariadb", copy_function=os.link)
    pw = password()
    lines = []
    for n in apps:
        if "mariadb" in load(n).services:
            lines += [f"CREATE DATABASE IF NOT EXISTS `{n}`;", f"CREATE USER IF NOT EXISTS '{n}'@'%' IDENTIFIED BY '{pw}';",
                      f"GRANT ALL ON `{n}`.* TO '{n}'@'%';"]
    (release / "mariadb/init.sql").write_text("\n".join(lines) + "\n")


def manifest(group, apps, public, old=False):
    probe = (REPO / "manifests/apps-stand.toml").read_text()
    pw = password()
    ca = subprocess.run(["base64", "-w0", "/srv/stand/tls/ca.pem"], capture_output=True, text=True).stdout
    text = [probe[probe.index("volume = true"):].replace("{PASSWORD}", pw).replace("{CA}", ca)]
    if os.environ.get("APPS_BENCH"):
        # Нагрузка идёт с одного адреса: учёт запросов остаётся, отказов нет.
        text.insert(0, "gateway_rate_per_ip = 1000000\ngateway_burst_per_ip = 2000000\ngateway_conns_per_ip = 64\n")
    if local_mariadb(apps):
        text.append(MARIADB)
    plain = {n for n in apps if not load(n).static}
    if plain and len(plain) < len(apps):
        sys.exit(f"без static в группе с именами сайтов: {' '.join(sorted(plain))}")
    if not plain:
        text.append(f'[server.probe]\nserver_name = ["probe.{DOMAIN}"]\ndefault_server = true\nproxy_pass = "probe"\n')
    always = b"restart_always" in (WORK / "wsos").read_bytes() if (WORK / "wsos").exists() else True
    for (name, v), (app, port, db) in layout(group).items():
        if name not in apps:
            continue
        wide = public and app.public
        app.target = target = Target(wide)
        app.pw, app.db, app.port, app.site = pw, db, port, site(app, v, port)
        app.version = app.versions[0 if old else 1]
        if app.static:
            text.append(server(app, v, WORK / "files" / name / app.version))
        for suffix, keys in app.programs(v).items():
            keys = dict(keys)
            kind = "job" if keys.pop("job", False) else "program"
            if os.environ.get("APPS_BENCH") and suffix == "" and "memory_mib" in keys:
                # Предел памяти программа видит как память машины: Node берёт под
                # него кучу. На Linux предела нет, поэтому здесь он мешать не должен.
                keys["memory_mib"] = max(keys["memory_mib"], 4096)
            base = {"profile": app.profile, "noexec": True, "code": [f"/app/{name}"]}
            if kind == "program":
                base["seal"] = suffix == ""
                if suffix == "":
                    base["port"] = port
                    if app.alone and v == "l":
                        base["replace"] = "stop-first"
                elif always:  # обработчики очередей выходят с кодом 0, потеряв базу
                    base["restart_always"] = True
                if suffix and not {"listen", "port", "after"} & keys.keys():
                    base["after"] = [f"{name}-{v}"]  # таблицы готовит задание, а его ждёт только главная
            else:
                base["before"] = f"{name}-{v}"
            if suffix:
                base["data"] = f"{name}-{v}"
            keys = {**base, **keys}
            # В command порт подставит система: у второго экземпляра он свой.
            keys["env"] = [f"{k}={x}".replace("{PORT}", str(port)) for k, x in ({"HOME": "/data"} | keys.pop("env", {})).items() if (k, x) != ("PORT", "{PORT}")]  # PORT даёт система
            if v == "p" and app.services and "outbound" not in keys:
                keys["outbound"] = [target.rule(s) for s in app.services] + (["dns"] if wide else [])
            if app.dns:
                keys["outbound"] = list(dict.fromkeys([*keys.get("outbound", []), "dns"]))
            if keys.pop("own", False):  # программа ходит на свои же порты listen
                keys["outbound"] = [*keys.get("outbound", []), *(f"127.0.0.1:{x}" for x in keys["listen"])]
            if keys.get("data") is None:
                keys.pop("data", None)
            body = "\n".join(f"{k} = {toml(x)}" for k, x in keys.items() if x is not None)
            text.append(f"[{kind}.{name}-{v}{suffix and '-' + suffix}]\n{body}\n")
    # Все запросы стенда — с одного адреса: решение по нему закрыло бы прогон.
    # Сами события видны командой breaches.
    text.append("[signal.breach]\nsoft_at = 0\nhard_at = 0\n")
    return "\n".join(text)


def base_dir(group):
    """Общая база группы; у Go — только сертификаты и часовые пояса."""
    kind = {"go": "bun", "obs": "bun", "php1": "php", "php2": "php", "php3": "php", "php4": "php", "php5": "php", "php6": "php", "php7": "php", "js3": "node", "js4": "node", "js": "node", "js2": "node", "js5": "node", "js6": "node", "py": "python", "py2": "python", "py3": "python", "py4": "python", "ruby2": "ruby", "native": "python"}.get(group, group)
    return WORK / "base" / kind


def deploy(group, args):
    apps = chosen(group, args)
    release = WORK / "release" / group
    shutil.rmtree(release, ignore_errors=True)
    release.mkdir(parents=True)
    build_all(apps)
    for name in apps:
        version = load(name).versions[0 if args.old else 1]
        # Ссылками: файлы собраны один раз, выпуск только читает их.
        subprocess.run(["cp", "-al", WORK / "files" / name / version, release / name], check=True)
        (release / name / ".done").unlink()
    if local_mariadb(apps):
        shared_mariadb(release, apps)
    shutil.copy(REPO / "userland/js/apps-stand.js", release)
    services(group, apps)
    flags = ["--live"] if args.live else []
    return ship(group, release, manifest(group, apps, args.public, args.old), group, flags)


def ship(group, release, text, name, flags):
    """Каталог и манифест — на машину; без --live — с перезагрузкой."""
    file = WORK / f"{name}.toml"
    file.write_text(text)
    file.chmod(0o600)
    command = [WORK / "wsos", "deploy", f"wsos@{SUT}", "--manifest", file, "--app", release, "--base", base_dir(group), "--untested",
               "--skip-native-check", "--hold", "--work", WORK / "bundle", *flags] + (
        ["--kernel", WORK / "kernel"] if (WORK / "kernel").exists() else [])
    if re.search(r"trial (held|boot|running)", console("release")):
        console("release", "confirm")
    began = time.time()
    r = subprocess.run(command, env=ssh_env(), cwd=WORK, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    code = re.search(r"^code: (\S+)", r.stdout, re.M)
    print("\n".join(l for l in r.stdout.splitlines() if not re.match(r"  [+~-] ", l)), f"\nвыпуск передан за {time.time() - began:.0f} с", flush=True)
    if code and code[1] == "needs-reboot":
        console("reboot", "now")
        return booted()
    return r.returncode


def stand(*args):
    # Соседний прогон мог как раз перезапускать службы.
    for n in range(8):
        r = subprocess.run(["/srv/stand/stand.sh", *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if not r.returncode:
            return
        time.sleep(8)
    raise RuntimeError(f"stand.sh {' '.join(args)}: {r.stdout[-300:]}")


def services(group, apps, shift=0):
    """Службы группы запущены, у каждого варианта p есть своя база."""
    stand("start", "pg", "mariadb", "valkey", "mailpit", *extra(apps))
    for (name, v), (_, _, db) in layout(group).items():
        if name in apps and v == "p":
            stand("app", name, str(db + shift))


def wipe(group, apps):
    """Перед циклом: пустой том машины, пустые базы, забытые поля сценариев.

    Сначала — выпуск без программ: прежние тут же установились бы заново.
    """
    for name in apps:
        for v in "lp":
            (WORK / "state" / f"{name}-{v}.json").unlink(missing_ok=True)
    release = WORK / "release/empty"
    release.mkdir(parents=True, exist_ok=True)
    shutil.copy(REPO / "userland/js/apps-stand.js", release)
    ship(group, release, manifest(group, [], False), "empty", [])
    tar = subprocess.run(["tar", "cf", "-", "-T", "/dev/null"], stdout=subprocess.PIPE, check=True).stdout
    for _ in range(12):  # после отменённого выпуска машина ещё возвращает /data к снимку
        said = console("volume", "import", "--replace", data=tar)
        if "is running" not in said:
            break
        time.sleep(10)
    print("том:", said.strip()[-300:], flush=True)
    if "import: 0 files" not in said:
        sys.exit("том не очищен")
    booted()
    for name in re.findall(r"^\s*(before-\S+)", console("volume", "snapshots"), re.M):
        console("volume", "drop", name, timeout=300)
    fresh(group, apps)


def fresh(group, apps, shift=0):
    """Чистые внешние базы: перед первой установкой и после трассы."""
    for (name, v), (_, _, db) in layout(group).items():
        if name in apps and v == "p":
            stand("drop", name, str(db + shift))
            stand("app", name, str(db + shift))


# Базы Valkey у трассы — не те, что у машины WS-OS: номера у всех групп одни,
# и трасса одной группы стёрла бы очередь другой, идущей на машине.
TRACED = 32


CYCLE = {
    "old": ["deploy --old", "run --old --steps main,restart,services,cut,reset,denied"],
    "live": ["deploy --live", "run --steps main,denied"],
    "back": ["rollback", "run --old --steps main"],
    "new": ["deploy --live", "run --steps main,long,denied"],
    "public": ["deploy --public --live", "run --public --steps main,services,denied"],
}


def cycle(group, args):
    """Шаг с отказом выпуска обрывает цикл; отказ одного сервиса — нет."""
    if args.start == "old":
        wipe(group, chosen(group, args))
    for name in list(CYCLE)[list(CYCLE).index(args.start):]:
        if name == "public" and not any(load(n).public for n in chosen(group, args)):
            print(f"=== {group} public: пропуск, варианта T нет ни у кого", flush=True)
            continue
        for command in CYCLE[name]:
            print(f"=== {group} {name}: {command}", flush=True)
            verb, *flags = command.split()
            chosen_ = [f"--{k}={v}" for k in ("only", "without") if (v := getattr(args, k))]
            if subprocess.run([sys.executable, __file__, verb, group, *flags, *chosen_]).returncode:
                print(f"=== {group} {name}: ОБРЫВ", flush=True)
                return 1
    console("release", "confirm")
    print(f"=== {group}: конец", flush=True)
    return 0


def booted():
    time.sleep(8)
    end = time.time() + 120
    while time.time() < end:
        found = re.search(r"running: .*", console("release"))
        if found:
            print("после перезагрузки:", found[0], flush=True)
            return 0
        time.sleep(1)
    print("машина не вернулась")
    return 1


def extra(apps):
    return sorted({s for name in apps for s in load(name).services} & {"rabbit", "mysql", "mongo", "opensearch", "elastic"})


def ssh_env():
    return {**os.environ, "WSOS_SSH_KEY": str(WORK / "keys/client"), "WSOS_KNOWN_HOSTS": str(WORK / "keys/known_hosts"),
            "WSOS_RELEASE_KEY": str(WORK / "keys/release"), "WSOS_REPO": str(REPO)}


def console(*command, timeout=60, data=None, again=True):
    """Молчание консоли — находка: оно видно в логе прогона, но цикл не обрывает."""
    try:
        return console_once(command, timeout, data)
    except subprocess.TimeoutExpired:
        print(f"FAIL консоль: {' '.join(command)}: нет ответа {timeout} с, {time.strftime('%T', time.gmtime())} UTC", flush=True)
        if not again or data is not None:
            raise
        return console(*command, timeout=timeout, again=False)


def console_once(command, timeout, data):
    return subprocess.run(["ssh", "-F", "/dev/null", "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={WORK}/keys/known_hosts",
                           "-o", "LogLevel=ERROR", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=5",
                           "-i", WORK / "keys/client", f"wsos@{SUT}", *command], capture_output=True, timeout=timeout,
                          input=data or b"").stdout.decode("utf-8", errors="replace")


def chosen(group, args):
    names = GROUPS[group].split()
    if args.only:
        names = [n for n in names if n in args.only.split(",")]
    return [n for n in names if n not in (args.without or "").split(",")]


# ---- Прогон -------------------------------------------------------------------

class State:
    """Вариант сервиса во время прогона; поля рецепта сохраняются между запусками."""

    def __init__(self, app, v, port, db):
        self.app, self.v, self.db, self.pw = app, v, db, password()
        self.admin = "Stand-" + self.pw[:20]
        self.url = site(app, v, port)
        self.http = Http(self.url)
        self.id = f"{app.name}-{v}"
        self.file = WORK / "state" / f"{self.id}.json"
        self.memo = json.loads(self.file.read_text()) if self.file.exists() else {}
        self.confirmed, self.failed, self.last_ok, self.gap, self.errors = [], 0, 0.0, 0.0, {}
        self.stop = threading.Event()

    def save(self):
        self.file.parent.mkdir(exist_ok=True)
        self.file.write_text(json.dumps(self.memo))

    def writer(self, run):
        n = 0
        self.last_ok = time.time()
        while not self.stop.is_set():
            mark = f"{run}n{n:04}"  # одной длины: иначе n1 находится внутри n10
            n += 1
            try:
                self.app.write(self, mark)
                now = time.time()
                self.gap, self.last_ok = max(self.gap, now - self.last_ok), now
                self.confirmed.append(mark)
                self.times[mark] = now
            except Exception as e:  # сбой — то, что проверяется
                self.failed += 1
                k = short(e)[:120]
                self.errors[k] = self.errors.get(k, 0) + 1
            self.stop.wait(0.4)


def short(e):
    text = f"{type(e).__name__}: {e}".replace("\n", " ")
    return text if len(text) < 700 else text[:120] + " … " + text[-560:]  # причина чаще в конце


def each(states, call, limit=150):
    """Вызов по всем вариантам сразу: {вариант: ошибка или None}."""
    out = {}
    with cf.ThreadPoolExecutor(len(states) or 1) as pool:
        jobs = {pool.submit(call, s): s for s in states}
        for job in cf.as_completed(jobs):
            try:
                job.result()
                out[jobs[job].id] = None
                print("  прошёл", jobs[job].id, flush=True)
            except Exception as e:
                out[jobs[job].id] = short(e)
                print("  ошибка", jobs[job].id, short(e), flush=True)
                if os.environ.get("TRACE"):
                    traceback.print_exception(e)
    return out


def ready(s, limit=90, alive=lambda: True):
    end = time.time() + limit
    while True:
        if not alive():
            raise Failed("программа завершилась")
        try:
            if s.http("GET", getattr(s.app, "health", "/"), ok=None, timeout=5).status < 500:
                return
        except OSError:
            pass
        if time.time() > end:
            raise Failed("не отвечает")
        time.sleep(1)


def fault(states, act, settle=60, power=False):
    """Сбой под записью: сколько каждый сервис молчал, что потерял, ожил ли сам."""
    run = "m" + os.urandom(4).hex()
    for s in states:
        s.confirmed, s.times, s.failed, s.gap, s.errors = [], {}, 0, 0.0, {}
        s.stop.clear()
    threads = [threading.Thread(target=s.writer, args=(run,), daemon=True) for s in states]
    for t in threads:
        t.start()
    time.sleep(3)
    began = time.time()
    act()
    healed = time.time()
    end = healed + settle
    while time.time() < end and any(s.last_ok < healed for s in states):
        time.sleep(0.5)
    time.sleep(2)
    for s in states:
        s.stop.set()
    for t in threads:
        t.join(25)
    out = {}
    for s in states:
        r = {"written": len(s.confirmed), "failed": s.failed, "gap": round(max(s.gap, 0), 1), "act": round(healed - began, 1)}
        lost = []
        if s.last_ok < healed:
            r["error"] = f"не ожил за {settle} с: {list(s.errors)[-1:]}"
        else:
            try:
                for m in s.confirmed:
                    if not s.app.has(s, m):
                        lost.append(m)
                        if len(lost) == 3:  # has ждёт очередь до двух минут
                            break
            except Exception as e:
                r["error"] = "проверка записей: " + short(e)
        if lost and power and s.app.synced is not True:
            at = sorted([began, *s.times.values()])
            off = max(zip(at, at[1:]), key=lambda x: x[1] - x[0])[0]  # перед самым долгим молчанием
            tail = [m for m in lost if off - (6 if s.app.synced is False else 0) <= s.times[m] <= off]
            r["unsynced"], lost = len(tail), [m for m in lost if m not in tail]
        if lost:
            r["error"] = f"потеряно {len(lost)}{'+' * (len(lost) == 3)} из {len(s.confirmed)}: {lost}"
        out[s.id] = r
    return out


# ---- Трасса ---------------------------------------------------------------------

def profiles():
    """Списки вызовов из manifest/src/profile.rs: имя — (разрешены, тихий отказ)."""
    text = (REPO / "manifest/src/profile.rs").read_text()
    lists = {m[1]: re.findall(r'^    "(\w+)",', m[2], re.M) for m in re.finditer(r"pub const (\w+): &\[&str\] =\s*&\[(.*?)\];", text, re.S)}
    lists |= {m[1]: re.findall(r'"(\w+)"', m[2]) for m in re.finditer(r"pub const (\w+): &\[&str\] = &\[([^\n]*)\];", text)}
    lists["CGO"] += lists["GO"] + lists["NATIVE"]
    lists["CGO_QUIET"] = lists["GO_QUIET"] + lists["NATIVE_QUIET"]
    return lists


def jailed(group, root):
    """bwrap с базой группы: каталоги те же, что у программы WS-OS."""
    base = base_dir(group)
    # Эти два файла WS-OS строит сама, если их нет в базе.
    own = {"passwd": "root:x:0:0:root:/:/bin/false\n", "group": "root:x:0:\n"}
    for name, text in own.items():
        (root / name).write_text(text)
    return ["bwrap", "--die-with-parent", *sum((["--ro-bind", x, f"/{x.name}"] for x in base.iterdir() if x.name != "data"), []), "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", "--tmpfs", "/etc",
            *sum((["--ro-bind", x, f"/etc/{x.name}"] for x in (base / "etc").iterdir() if x.name != "resolv.conf"), []), "--ro-bind", "/etc/resolv.conf", "/etc/resolv.conf",
            *sum((["--ro-bind", root / x, f"/etc/{x}"] for x in own if not (base / "etc" / x).exists()), []), "--bind", root / "data", "/data"]


NGINX = """upstream app {{
    {servers}
    keepalive 128;
}}
server {{
    listen {sut}:{port} backlog=4096;
    client_max_body_size 64m;
    {files}
    location {place} {{
        proxy_pass http://app;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
    }}
}}
"""


def host(group, args):
    """Сервис на Linux: файлы, база и окружение выпуска, снаружи nginx."""
    (name, v), (app, port, db) = next(i for i in layout(group).items() if i[0] == (args.only, args.variant))
    app.target, app.pw, app.db, app.port, app.site = Target(False), password(), db, port, site(app, v, port)
    version = app.version = app.versions[1]
    root, own, code = WORK / "host" / f"{name}-{v}", port + 20000, WORK / "files" / name / version
    shutil.rmtree(root, ignore_errors=True)
    (root / "data").mkdir(parents=True)
    # Внешний порт — у nginx, поэтому программе достаётся свой; экземпляров
    # столько же, сколько у WS-OS, иначе скорость не сравнить.
    count = app.programs(v)[""].get("instances", 1)
    # Без max_fails=0 запрос до старта программы выключил бы все экземпляры на 10 с.
    servers = " ".join(f"server 127.0.0.1:{own + i} max_fails=0;" for i in range(count))
    # Файлы сайта — как у WS-OS: из того же каталога, минуя PHP.
    files = f"root {code}/{app.static}; location / {{ try_files $uri @app; }}" if app.static else ""
    for path, to in app.locations(code).items() if app.static else ():
        files += f" location {path} {{ alias {code}/{app.static}/{to}; }}"
    pathlib.Path("/etc/nginx/conf.d/app.conf").write_text(NGINX.format(sut=SUT, port=80 if app.static else port, servers=servers, files=files, place="@app" if app.static else "/"))
    subprocess.run(["systemctl", "reload-or-restart", "nginx"], check=True)
    run = []
    for suffix, keys in sorted(app.programs(v).items(), key=lambda i: (not i[1].get("job"), i[0] == "")):
        if keys.get("schedule"):  # на скорость страниц не влияет
            continue
        # /tmp в памяти и общий у экземпляров, как у WS-OS: там сессии PHP.
        tmp = pathlib.Path("/dev/shm") / f"{name}-{v}{suffix}"
        shutil.rmtree(tmp, ignore_errors=True)
        tmp.mkdir()
        for i in range(keys.get("instances", 1)):
            at = str(own + i)
            env = {"PORT": at, "HOME": "/data", "PATH": "/bin", "SSL_CERT_FILE": "/etc/ssl/certs/ca-certificates.crt"} | {k: str(x).replace("{PORT}", at) for k, x in keys.get("env", {}).items()}
            bind = ["--bind", own_copy(code, root / f"code{i}")] if keys.get("writable") else ["--ro-bind", code]
            command = [*jailed(group, root), "--bind", tmp, "/tmp", *bind, f"/app/{name}", "--remount-ro", "/", "--clearenv", *sum((["--setenv", k, x] for k, x in env.items()), []), *[c.replace("{PORT}", at) for c in keys["command"]]]
            child = subprocess.Popen(command, stdout=(root / f"{suffix or 'main'}{i or ''}.log").open("w"), stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
            if not keys.get("job"):
                run.append(child)
            elif child.wait(2400):
                sys.exit(f"задание {suffix}: код {child.returncode}: {tail(root / f'{suffix}.log')}")
    print("запущен", flush=True)
    for c in run:
        c.wait()
    sys.exit("программа завершилась")


def bench(group, args):
    """Нагрузка wrk на запрос, которым рецепт ищет свою запись: 1, 16 и 64 соединения."""
    (name, v), (app, port, db) = next(i for i in layout(group).items() if i[0] == (args.only, args.variant))
    app.target, app.pw, app.db, app.port, app.site = Target(False), password(), db, port, site(app, v, port)
    s = State(app, v, port, db)
    s.memo = {}
    ready(s, 900)
    app.setup(s)
    app.main(s)
    app.write(s, "bench1")
    if not app.has(s, "bench1"):
        sys.exit("запись не найдена")
    q = s.http.last
    headers = {**dict(q.header_items()), "Host": urllib.parse.urlsplit(app.site).netloc}
    # wrk ищет имя в DNS, а его там нет: адрес — машины, имя — в заголовке.
    url = q.full_url.replace(app.site, f"http://{SUT}" if app.static else app.site, 1)
    if app.guest:
        headers.pop("Cookie", None)
    a = s.http("GET", q.full_url, headers=dict(q.headers))
    flags = sum((["-H", f"{k}: {x}"] for k, x in headers.items()), [])
    for c in 1, 16, 64:
        for seconds in 5, args.seconds:  # первый прогон — прогрев
            out = subprocess.run(["wrk", "-t", str(min(c, 4)), "-c", str(c), "-d", str(seconds), "--timeout", "30s", "--latency", *flags, url], capture_output=True, text=True, check=True).stdout
        unit = {"us": 0.001, "ms": 1, "s": 1000, "m": 60000}
        ms = {p: float(x) * unit[u] for p, x, u in re.findall(r"^ +(50|99)% +([\d.]+)(us|ms|s|m) *$", out, re.M)}
        bad = re.search(r"Non-2xx or 3xx responses: (\d+)", out)
        errors = re.search(r"Socket errors: (.*)", out)
        row = {"at": time.strftime("%F %T"), "label": args.label, "app": s.id, "c": c, "rps": float(re.search(r"Requests/sec: +([\d.]+)", out)[1]), "p50": ms["50"], "p99": ms["99"],
               "bytes": len(a.body), "bad": int(bad[1]) if bad else 0, "errors": errors[1] if errors else ""}
        print(json.dumps(row, ensure_ascii=False), flush=True)
        with (WORK / "bench.jsonl").open("a") as f:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")


def trace(group, args):
    """Программы группы здесь же, в той же базе и с тем же окружением: лишние вызовы видны разом."""
    lists, names = profiles(), chosen(group, args)
    # Базы — с теми же именами, что у машины WS-OS: трасса их пересоздаёт.
    if subprocess.run(["pgrep", "-f", f"group.py cycle {group}( |$)"], stdout=subprocess.DEVNULL).returncode == 0:
        sys.exit(f"идёт цикл группы {group}: трасса испортила бы его базы")

    def one(item):
        (name, v), (app, port, db) = item
        app = copy.copy(app)  # варианты идут рядом, а адреса у них свои
        port += 1000 * (1 + list(GROUPS).index(group))  # трассы разных групп идут рядом
        db += TRACED
        app.target, app.pw, app.db, app.port, app.site = Target(False), password(), db, port, f"http://127.0.0.1:{port}"
        root = WORK / "trace" / f"{name}-{v}"
        shutil.rmtree(root, ignore_errors=True)
        (root / "data").mkdir(parents=True)
        version = app.version = app.versions[1]
        run, out = [], []
        jail = jailed(group, root)
        code = WORK / "files" / name / version
        programs = sorted(app.programs(v).items(), key=lambda i: (not i[1].get("job"), i[0] == ""))
        try:
            for suffix, keys in programs:
                env = {k: str(x).replace("{PORT}", str(port)) for k, x in keys.get("env", {}).items()}
                env = {"PORT": str(port), "HOME": "/data", "PATH": "/bin", "SSL_CERT_FILE": "/etc/ssl/certs/ca-certificates.crt"} | env
                command = ["setpriv", "--pdeathsig", "KILL", "strace", "-f", "-qq", "-o", root / f"{suffix or 'main'}.st", "-e", "signal=none", *jail,
                           *(["--bind", own_copy(code, root / "code"), f"/app/{name}"] if keys.get("writable") else ["--ro-bind", code, f"/app/{name}"]), "--remount-ro", "/", "--clearenv",
                           *sum((["--setenv", k, x] for k, x in env.items()), []), *[c.replace("{PORT}", str(port)) for c in keys["command"]]]
                log = (root / f"{suffix or 'main'}.log").open("w")
                child = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, start_new_session=True)
                if keys.get("job"):
                    out.append(f"задание {suffix}: код {child.wait(2400)}")
                else:
                    run.append(child)
            s = State(app, v, port, db)
            s.url = s.http.base = f"http://127.0.0.1:{port}"
            s.memo = {}
            try:
                ready(s, 240, lambda: run[-1].poll() is None)
                app.setup(s)
                app.main(s)
                app.write(s, "trace1")
                out.append("сценарий прошёл" if app.has(s, "trace1") else "запись не найдена")
            except Exception as e:
                out.append(f"FAIL {short(e)} | {tail(root / 'main.log')}")
        finally:
            for signal, pause in (15, 1.5), (9, 0):
                for c in run:
                    try:
                        os.killpg(c.pid, signal)
                    except ProcessLookupError:
                        pass
                time.sleep(pause)
        extra, silent = {}, set()
        for f in root.glob("*.st"):
            own, seen = False, {}
            with f.open(errors="replace") as lines:
                for line in lines:
                    # До последнего execve работает bwrap, а не программа.
                    if " execve(" in line and not own:
                        own = f'"{programs_path(line)}"' in "".join(json.dumps(k["command"]) for _, k in programs)
                        continue
                    m = re.match(r"\d+ +(\w+)\(", line) if own else None
                    if m:
                        seen.setdefault(m[1], line.strip()[:110])
            # У программ сервиса профили бывают разные: Rails и поток на Node.
            suffix = "" if f.stem == "main" else f.stem
            kind = next((k.get("profile", app.profile) for x, k in programs if x == suffix), app.profile).upper()
            allowed, quiet = set(lists[kind]), set(lists[kind + "_QUIET"])
            extra |= {k: x for k, x in seen.items() if k not in allowed | quiet | {"exit_group", "restart_syscall", "flock"}}
            silent |= set(seen) & quiet
        return f"{name}-{v} [{app.profile}] {'; '.join(out)}\n    вне профиля: {' '.join(sorted(extra)) or 'нет'}; тихий отказ: {' '.join(sorted(silent)) or 'нет'}"

    # Вариант l у PHP — тот же код с той же MariaDB: здесь хватает p.
    items = [i for i in layout(group).items() if i[0][0] in names and not (i[0][1] == "l" and local_mariadb([i[0][0]]))]
    build_all(names)
    services(group, names, TRACED)
    fresh(group, names, TRACED)
    with cf.ThreadPoolExecutor(8) as pool:
        for line in pool.map(one, items):
            print(line, flush=True)
    fresh(group, names, TRACED)


def own_copy(code, to):
    if not to.exists():
        subprocess.run(["cp", "-a", code, to], check=True)
    return to


def tail(path):
    return " / ".join([l for l in path.read_text(errors="replace").splitlines() if not re.search(r"(Accepted|Closing)$", l)][-4:])[-500:]


def programs_path(line):
    m = re.search(r'execve\("([^"]*)"', line)
    return m[1] if m else "?"


def files(s, code):
    """Файл сайта приходит целиком и от входной точки, а закрытое — не приходит."""
    tree = code / s.app.static
    for end in "css", "js":
        found = next((p for p in sorted(tree.rglob(f"*.{end}")) if p.stat().st_size and re.fullmatch(r"[\w./-]+", str(p.relative_to(tree)))), None)
        if found:
            break
    else:
        found = next(p for p in sorted(tree.rglob("*")) if p.is_file() and p.stat().st_size)
    guest = Http(s.url)
    path = "/" + urllib.parse.quote(str(found.relative_to(tree)))
    a = guest("GET", path)
    if a.body != found.read_bytes() or "X-Powered-By" in a.headers:
        raise Failed(f"{path}: не файл сайта, а {a.plain[:100]}")
    for path in "/_stand/router.php", "/_stand/setup.php", "/composer.json", "/.env":
        a = guest("GET", path, ok=None)
        if a.status == 200 and ("<?php" in a.text or '"require"' in a.text or "DB_" in a.text):
            raise Failed(f"{path}: виден исходник")


def run(group, args):
    names = chosen(group, args)
    states = []
    for (name, v), (app, port, db) in layout(group).items():
        if name in names and (args.variant or v) == v and (app.public or not args.public):
            app = copy.copy(app)  # у варианта свои адреса и порт
            app.target, app.pw, app.db, app.port, app.site = Target(args.public), password(), db, port, site(app, v, port)
            states.append(State(app, v, port, db))
    steps = args.steps.split(",")
    results = {s.id: {} for s in states}

    def record(step, out):
        for k, r in out.items():
            r = {"error": r} if isinstance(r, str) else (r or {})
            results[k][step] = r
            print(f"{'FAIL' if r.get('error') else 'ok  '} {step:9} {k:16} {json.dumps(r, ensure_ascii=False) if r else ''}", flush=True)
        with (WORK / "results.jsonl").open("a") as f:
            for k, r in out.items():
                r = {"error": r} if isinstance(r, str) else (r or {})
                f.write(json.dumps({"at": time.strftime("%F %T"), "group": group, "app": k, "step": step, "public": args.public, **r}, ensure_ascii=False) + "\n")

    def first(s):
        ready(s)
        s.app.setup(s)
        s.save()
        s.app.main(s)
        s.app.write(s, "first" + os.urandom(3).hex())
        if s.app.static:
            files(s, WORK / "files" / s.app.name / s.app.versions[0 if args.old else 1])

    if "main" in steps:
        # Первая установка: задания всех сервисов идут разом и делят процессор и
        # базу; сценарий рядом с ними упирался бы в срок ответа шлюза.
        began = time.time()
        each(states, lambda s: ready(s, 900), 930)
        print(f"установка: {time.time() - began:.0f} с", flush=True)
        record("main", each(states, first))
    else:
        record("login", each(states, lambda s: (ready(s), s.app.setup(s))))
    broken = {k for k, r in results.items() if any(x.get("error") for x in r.values())}
    alive = [s for s in states if s.id not in broken]
    outside = [s for s in alive if s.v == "p" and s.app.services]
    used = sorted({x for s in outside for x in s.app.services} - {"smtp"})

    def restart_all():
        with cf.ThreadPoolExecutor(8) as pool:
            list(pool.map(lambda s: console("restart", s.id), alive))

    if "restart" in steps:
        record("restart", fault(alive, restart_all))
    if "services" in steps and outside:
        record("services", fault(outside, lambda: subprocess.run(["/srv/stand/stand.sh", "restart", *used], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)))
    for step, seconds in (("cut", 30), ("long", 300)):
        if step in steps and outside:
            record(step, fault(outside, lambda: subprocess.run(["/srv/stand/stand.sh", "cut", str(seconds)], check=True), 90))
    if "reset" in steps:
        def reset():
            subprocess.run([WORK / "reset"], check=True)
            time.sleep(5)
            for s in alive:
                with contextlib.suppress(Failed):  # кто не ожил, скажет fault
                    ready(s)
        record("reset", fault(alive, reset, 90, power=True))
        # Три сброса за час ядро приняло бы за цикл падений.
        console("boot", "confirm")
    if "denied" in steps:
        lines = [l for l in console("log", "4000").splitlines() if " metrics: " not in l]
        bad = re.compile(r"outside profile|EACCES|: killed|not in the manifest|out of memory|ENOBUFS|panicked|(?-i:EXCEPTION)|exited with code|crash loop", re.I)
        # Прежние процессы при подмене выпуска; проверка обновлений и статистика — в интернет.
        usual = re.compile(r"\(SIGTERM\)|exited with code 143|: outbound .* is not in the manifest", re.I)
        out = {}
        for s in states:
            mine = [l for l in lines if re.search(rf"\b{re.escape(s.id)}\b", l) and bad.search(l) and not l.endswith("exited with code 0") and not usual.search(l) and not (s.app.usual and re.search(s.app.usual, l))]
            kinds = {}
            for l in mine:
                k = re.sub(r"^\S+ \S+ ", "", l)
                k = re.sub(r"\d+", "N", k)[:220]
                kinds[k] = kinds.get(k, 0) + 1
            out[s.id] = {"error": json.dumps(kinds, ensure_ascii=False)} if kinds else {}
        record("denied", out)
        # Отказ мог принести решение по адресу стенда: оно закрыло бы ему порты.
        for l in console("bans").splitlines():
            if l.startswith("ban "):
                print("решение снято:", l)
                console("unban", l.split()[1])
    print(f"итого без ошибок: {sum(not any(x.get('error') for x in r.values()) for r in results.values())} из {len(results)}")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("command", choices=["build", "deploy", "run", "show", "trace", "rollback", "fresh", "cycle", "host", "bench"])
    p.add_argument("group", choices=GROUPS)
    p.add_argument("names", nargs="*")
    for flag in ("--old", "--live", "--public", "--force"):
        p.add_argument(flag, action="store_true")
    p.add_argument("--only")
    p.add_argument("--without")
    p.add_argument("--variant")
    p.add_argument("--label")
    p.add_argument("--seconds", type=int, default=20)
    p.add_argument("--from", dest="start", choices=list(CYCLE), default="old")
    p.add_argument("--steps", default="main,restart,services,cut,reset,denied")
    args = p.parse_args()
    WORK.mkdir(exist_ok=True)
    if args.command == "build":
        build_all(args.names or GROUPS[args.group].split(), args.force)
    elif args.command == "deploy":
        sys.exit(deploy(args.group, args))
    elif args.command == "rollback":
        out = console("release", "rollback", timeout=200).strip()  # прежние программы встают до минуты
        print(out)
        # Подменённый на ходу выпуск ядро возвращает само.
        if "without a reboot" not in out:
            console("reboot", "now")
            sys.exit(booted())
    elif args.command == "cycle":
        sys.exit(cycle(args.group, args))
    elif args.command == "fresh":
        fresh(args.group, chosen(args.group, args))
    elif args.command == "trace":
        trace(args.group, args)
    elif args.command in ("host", "bench"):
        {"host": host, "bench": bench}[args.command](args.group, args)
    elif args.command == "show":
        print(manifest(args.group, chosen(args.group, args), args.public, args.old))
    else:
        run(args.group, args)


if __name__ == "__main__":
    main()
