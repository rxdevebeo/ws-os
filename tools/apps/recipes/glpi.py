"""GLPI: учёт техники и заявок; записи — через формы."""
import re
from _php import PhpApp


class Recipe(PhpApp):
    versions = ("12.0.2", "12.0.3")
    root = "public"
    stored = ("/data/config/config_db.php",)
    dirs = ("/data/config", "/data/files", "/data/marketplace") + tuple("/data/files/" + d for d in (
        "_cache", "_cron", "_dumps", "_graphs", "_inventories", "_locales", "_lock", "_log", "_pictures", "_plugins", "_rss", "_sessions", "_themes", "_tmp", "_uploads"))
    php = ("memory_limit=384M", "session.cookie_httponly=1")
    memory = 512

    def build(self, b):
        b.unpack(f"https://github.com/glpi-project/glpi/releases/download/{b.v}/glpi-{b.v}.tgz", strip=1)
        (b.out / "inc/downstream.php").write_text("<?php\ndefine('GLPI_CONFIG_DIR', '/data/config');\ndefine('GLPI_VAR_DIR', '/data/files');\ndefine('GLPI_MARKETPLACE_DIR', '/data/marketplace');\ndefine('GLPI_LOG_DIR', '/data/files/_log');\n")
        # Установка и обновление — одна команда за запуск: консоль GLPI кончается выходом.
        self.finish(b, r'''
$root = dirname(__DIR__);
chdir($root);
$db = is_file('/data/config/config_db.php');
$_SERVER['argv'] = $argv = $db ? ['console', 'database:update', '--no-interaction', '--allow-superuser', '--allow-unstable', '--skip-db-checks'] : ['console', 'database:install', '--no-interaction', '--allow-superuser', '--no-telemetry', '--force',
    '-H', getenv('DB_HOST'), '-P', getenv('DB_PORT'), '-d', getenv('DB_NAME'), '-u', getenv('DB_USER'), '-p', getenv('DB_PASSWORD'), '-L', 'en_GB'];
$_SERVER['argc'] = $argc = count($argv);
require 'bin/console';
''')

    def setup(self, s):
        s.http.jar.clear()
        s.http.headers["Origin"] = s.url
        a = s.http("GET", "/")
        names = {k: a.find(rf'<input[^>]*id="{i}"[^>]*name="([^"]*)"|<input[^>]*name="([^"]*)"[^>]*id="{i}"') for k, i in (("u", "login_name"), ("p", "login_password"))}
        form = {names["u"]: "glpi", names["p"]: "glpi", "auth": "local", "submit": "1", "_glpi_csrf_token": self.token(a)}
        s.http("POST", "/front/login.php", form=form, timeout=60)

    def token(self, a):
        # GLPI 12 на страницах без сеанса метку не ставит, а сверяет источник запроса.
        m = re.search(r'(?:name="_glpi_csrf_token" value|property="glpi:csrf_token" content)="([^"]*)"', a.text)
        return m[1] if m else ""

    def main(self, s):
        self.write(s, "hello")
        assert self.has(s, "hello")
        s.http("GET", "/front/ticket.php").find("(<html|<!DOCTYPE html)")

    def write(self, s, mark):
        t = self.token(s.http("GET", "/front/computer.form.php"))
        a = s.http("POST", "/front/computer.form.php", form={"_glpi_csrf_token": t, "add": "1", "name": mark, "entities_id": "0"}, timeout=15)
        assert mark in a.text, f"{a.url}: {a.plain[:300]}"  # отказ GLPI тоже отдаёт с кодом 200

    def has(self, s, mark):
        a = s.http("GET", f"/front/computer.php?criteria%5B0%5D%5Bfield%5D=1&criteria%5B0%5D%5Bsearchtype%5D=contains&criteria%5B0%5D%5Bvalue%5D={mark}")
        return bool(re.search(rf"computer\.form\.php\?id=\d+[^>]*>[^<]*{mark}", a.text))
