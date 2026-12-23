"""wallabag: сохранённые статьи через API."""
from _php import PhpApp


class Recipe(PhpApp):
    versions = ("2.6.18", "2.6.19")
    services = ("pg",)
    root = "web"
    front = "/app.php"
    links = {"data": "/data/bag", "web/assets/images": "/data/images", "app/config/parameters.yml": "/data/parameters.yml"}
    dirs = ("/data/logs", "/data/sessions", "/data/bag/db", "/data/images")
    php = ("memory_limit=320M", "error_reporting=22527")
    names = 20000

    def build(self, b):
        b.unpack(f"https://github.com/wallabag/wallabag/releases/download/{b.v}/wallabag-{b.v}.tar.gz", strip=1)
        b.sh("cp $OUT/app/config/parameters.yml.dist $OUT/app/config/parameters.dist.yml 2>/dev/null || cp $OUT/app/config/parameters.yml $OUT/app/config/parameters.dist.yml")
        # Кэш — свой у каждой версии: старая работает, пока готовится новая, а
        # после сброса он остаётся (cache:clear второй раз ломает сам себя).
        self.links = Recipe.links | {"var/cache": f"/data/cache-{b.v}", "var/logs": "/data/logs", "var/sessions": "/data/sessions"}
        b.sh("rm -rf $OUT/var; mkdir $OUT/var")
        self.finish(b, r'''
$root = dirname(__DIR__);
chdir($root);
@mkdir(readlink("$root/var/cache"));
require $root . '/vendor/autoload.php';
$e = fn($n) => getenv($n);
$p = Symfony\Component\Yaml\Yaml::parseFile($root . '/app/config/parameters.dist.yml');
$pg = $e('DB_HOST') !== '127.0.0.1';
$p['parameters'] = array_merge($p['parameters'], ['database_driver' => $pg ? 'pdo_pgsql' : 'pdo_sqlite', 'database_host' => $pg ? $e('DB_HOST') : null, 'database_port' => $pg ? 5432 : null, 'database_name' => $e('DB_NAME'), 'database_user' => $e('DB_USER'), 'database_password' => $e('DB_PASSWORD'),
    'database_path' => $pg ? null : '/data/bag/db/wallabag.sqlite', 'database_charset' => 'utf8', 'domain_name' => $e('SITE_URL'), 'secret' => $e('DB_PASSWORD'), 'fosuser_registration' => false]);
file_put_contents('/data/parameters.yml', Symfony\Component\Yaml\Yaml::dump($p));
$k = new AppKernel('prod', false);
$app = new Symfony\Bundle\FrameworkBundle\Console\Application($k);
$app->setAutoExit(false);
$run = fn(array $a) => $app->run(new Symfony\Component\Console\Input\ArrayInput($a + ['--no-interaction' => true]));
if (!is_file('/data/done')) { $run(['command' => 'wallabag:install']) === 0 || exit(1); touch('/data/done'); } else { $run(['command' => 'doctrine:migrations:migrate']) === 0 || exit(1); }
''')

    def setup(self, s):
        s.http.jar.clear()
        a = s.http("GET", "/login")
        s.http("POST", "/login_check", form={"_username": "wallabag", "_password": "wallabag", "_csrf_token": a.find(r'name="_csrf_token" value="([^"]*)"')})
        if "client" not in s.memo:
            t = s.http("GET", "/developer/client/create").find(r'name="client\[_token\]"[^>]*value="([^"]*)"')
            a = s.http("POST", "/developer/client/create", form={"client[name]": "stand", "client[redirect_uris]": "", "client[_token]": t, "client[save]": ""})
            import re
            s.memo["client"] = re.findall(r"<code>([^<]{20,})</code>", a.text)[:2]
        ident, secret = s.memo["client"]
        s.http.headers.pop("Authorization", None)
        s.http.headers["Authorization"] = "Bearer " + s.http("POST", "/oauth/v2/token", form={"grant_type": "password", "client_id": ident, "client_secret": secret, "username": "wallabag", "password": "wallabag"}).json["access_token"]

    def main(self, s):
        self.write(s, "hello")

    def write(self, s, mark):
        s.http("POST", "/api/entries.json", {"url": f"http://stand.example.com/{mark}", "title": mark, "content": "<p>text</p>"}, timeout=20)

    def has(self, s, mark):
        return s.http("GET", f"/api/entries/exists.json?url=http://stand.example.com/{mark}").json["exists"]
