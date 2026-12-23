"""Flarum: обсуждения через API."""
from _php import PhpApp


class Recipe(PhpApp):
    # Ветка 2 различает MySQL и MariaDB: с драйвером mysql запросы к JSON — ошибка синтаксиса.
    # Откат с ветки 2 на 1 Flarum не поддерживает: база уже переделана.
    versions = ("2.0.0", "2.1.0")
    root = "public"
    writable = True
    stored = ("/data/config.php",)
    links = {"config.php": "/data/config.php", "public/assets": "/data/assets"}
    php = ("memory_limit=256M",)

    def build(self, b):
        # Кэш — у каждой версии свой: во время подмены прежняя ещё пишет в него.
        store = f"/data/storage-{b.v}"
        self.links = Recipe.links | {"storage": store}
        self.dirs = tuple(f"{store}/{d}" for d in ("cache", "formatter", "less", "locale", "logs", "sessions", "tmp", "views")) + ("/data/assets",)
        b.sh("rmdir $OUT; mkdir -p $OUT")
        self.composer(b, f"composer create-project --no-install --no-interaction flarum/flarum . v{b.v} && composer config platform.php 8.4.29 && "
                         "composer install --no-dev --no-interaction --no-progress --ignore-platform-req=ext-*")
        b.sh("cp -r $OUT/public/assets $OUT/.assets 2>/dev/null || mkdir -p $OUT/.assets")
        self.finish(b, r'''
$root = dirname(__DIR__);
chdir($root);
wsos_copy($root . '/.assets', '/data/assets');
$e = fn($n) => getenv($n);
file_put_contents('/tmp/i.json', json_encode(['debug' => false, 'baseUrl' => $e('SITE_URL'),
    'databaseConfiguration' => ['driver' => (int) json_decode(file_get_contents($root . '/composer.json'), true)['require']['flarum/core'][1] >= 2 ? 'mariadb' : 'mysql', 'host' => $e('DB_HOST'), 'port' => (int) $e('DB_PORT'), 'database' => $e('DB_NAME'), 'username' => $e('DB_USER'), 'password' => $e('DB_PASSWORD'), 'prefix' => ''],
    'adminUser' => ['username' => 'root1', 'password' => $e('ADMIN_PASSWORD'), 'password_confirmation' => $e('ADMIN_PASSWORD'), 'email' => 'r@apps.test'],
    'settings' => ['forum_title' => 'Forum', 'mail_driver' => 'log']]));
$argv = $_SERVER['argv'] = is_file('/data/config.php') ? ['flarum', 'migrate'] : ['flarum', 'install', '-f', '/tmp/i.json'];
$_SERVER['argc'] = $argc = count($argv);
ob_start(fn($s) => str_replace("#!/usr/bin/env php\n", '', $s));
require $root . '/flarum';
''')

    def setup(self, s):
        s.http.headers["Authorization"] = ""
        t = s.http("POST", "/api/token", {"identification": "root1", "password": s.admin}).json["token"]
        s.http.headers["Authorization"] = "Token " + t

    def main(self, s):
        self.write(s, "Hello topic")
        s.http("GET", "/", headers={"Authorization": ""}, timeout=60).find("(Hello topic|flarum)")

    def write(self, s, mark):
        s.http("POST", "/api/discussions", {"data": {"type": "discussions", "attributes": {"title": mark, "content": mark}}}, timeout=15)

    def has(self, s, mark):
        return any(d["attributes"]["title"] == mark for d in s.http("GET", f"/api/discussions?filter[q]={mark}").json["data"])
