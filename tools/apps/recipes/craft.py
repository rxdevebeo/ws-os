"""Craft CMS: токены GraphQL через панель управления."""
import time
from _php import PhpApp


class Recipe(PhpApp):
    versions = ("5.12.7", "5.12.8")
    root = "web"
    links = {"storage": "/data/storage", "web/cpresources": "/data/cpresources", "config/project": "/data/project", "config/license.key": "/data/license.key"}
    dirs = ("/data/storage", "/data/cpresources", "/data/project")
    php = ("memory_limit=384M",)
    memory = 448
    names = 20000

    def build(self, b):
        b.sh("rmdir $OUT; mkdir $OUT")
        self.composer(b, "composer create-project --no-scripts --no-install --no-interaction --ignore-platform-reqs craftcms/craft . && composer config platform.php 8.4.29 && "
                         f"composer require --no-scripts --no-interaction --update-no-dev --ignore-platform-reqs craftcms/cms:{b.v} && rm -f .env")
        self.finish(b, r'''
$root = dirname(__DIR__);
chdir($root);
$e = fn($n) => getenv($n);
$my = new mysqli($e('DB_HOST'), $e('DB_USER'), $e('DB_PASSWORD'), $e('DB_NAME'), (int) $e('DB_PORT'));
$done = $my->query("SHOW TABLES LIKE 'info'")->num_rows > 0;
$argv = $_SERVER['argv'] = $done ? ['craft', 'up', '--interactive=0'] : ['craft', 'install/craft', '--interactive=0', '--username=root1', '--email=r@example.com', '--password=' . $e('ADMIN_PASSWORD'), '--site-name=Stand', '--site-url=' . $e('SITE_URL'), '--language=en'];
$_SERVER['argc'] = $argc = count($argv);
require $root . '/bootstrap.php';
$app = require CRAFT_VENDOR_PATH . '/craftcms/cms/bootstrap/console.php';
exit($app->run());
''')

    def env(self, v):
        e = super().env(v)
        return e | {"CRAFT_ELEVATED_SESSION_DURATION": "0", "CRAFT_APP_ID": "stand", "CRAFT_ENVIRONMENT": "production", "CRAFT_SECURITY_KEY": self.pw, "CRAFT_DB_DRIVER": "mysql", "CRAFT_DB_SERVER": e["DB_HOST"], "CRAFT_DB_PORT": "3306", "CRAFT_DB_DATABASE": self.name, "CRAFT_DB_USER": self.name, "CRAFT_DB_PASSWORD": self.pw,
                    "CRAFT_ALLOW_ADMIN_CHANGES": "true", "CRAFT_ALLOW_UPDATES": "false", "CRAFT_STREAM_LOG": "true", "PRIMARY_SITE_URL": self.site, "CRAFT_RUN_QUEUE_AUTOMATICALLY": "false", "CRAFT_CP_TRIGGER": "admin", "CRAFT_OMIT_SCRIPT_NAME_IN_URLS": "true"}

    def token(self, a):
        return a.find(r'csrfTokenValue"?:\s*"([^"]+)"').encode().decode("unicode_escape")

    def setup(self, s):
        s.http.jar.clear()
        t = self.token(s.http("GET", "/admin/login", timeout=60))
        a = s.http("POST", "/admin/actions/users/login", form={"loginName": "root1", "password": s.admin, "CRAFT_CSRF_TOKEN": t}, headers={"Accept": "application/json"}, timeout=60).json
        s.token = a.get("csrfTokenValue") or self.token(s.http("GET", "/admin/dashboard", timeout=60))
        if "schema" not in s.memo:
            s.http("POST", "/admin/actions/graphql/save-schema", form={"name": "stand", "CRAFT_CSRF_TOKEN": s.token}, headers={"Accept": "application/json"}, ok=(200, 405), timeout=60)  # 405 — после перенаправления на тот же адрес
            s.memo["schema"] = s.http("GET", "/admin/graphql/schemas").find(r'"id":"?(\d+)"?[^{}]*?"(?:title|name)":"stand"')

    def main(self, s):
        self.write(s, f"hello{time.time_ns()}")  # метка не повторяется

    def write(self, s, mark):
        s.http("POST", "/admin/actions/graphql/save-token", form={"name": mark, "accessToken": mark, "enabled": "1", "schema": s.memo["schema"], "CRAFT_CSRF_TOKEN": s.token}, headers={"Accept": "application/json"}, ok=(200, 405), timeout=20)

    def has(self, s, mark):
        return mark in s.http("GET", "/admin/graphql/tokens").text
