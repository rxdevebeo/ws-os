"""Symfony Demo: блог, записи через панель управления."""
import time
from _php import PhpApp


class Recipe(PhpApp):
    public = True
    versions = ("3.1.0", "3.2.0")
    usual = r"write to /app/symfony/vendor/symfony/cache/.* refused"  # свои файлы — замки: открывает r+, затем r
    services = ("pg",)
    root = "public"
    links = {f"var/{d}": f"/data/var/{d}" for d in ("log", "share")}  # var/assets — часть выпуска
    dirs = ("/data/var/log", "/data/var/share", "/data/var/sessions")
    php = ("memory_limit=256M", "variables_order=EGPCS", "session.save_path=/data/var/sessions")  # /tmp не переживает сброс; среда — без .env: в выпуск он не идёт
    names = 20000

    def build(self, b):
        b.unpack(f"https://github.com/symfony/demo/archive/refs/tags/v{b.v}.tar.gz", strip=1)
        self.composer(b, "composer config platform.php 8.4.29 && APP_ENV=prod composer install --no-dev --optimize-autoloader --no-interaction --ignore-platform-req=ext-* --no-scripts; composer require --no-scripts --no-interaction --update-no-dev --ignore-platform-req=ext-* doctrine/doctrine-fixtures-bundle; "
                         "sed -i \"s/DoctrineFixturesBundle::class => .*/DoctrineFixturesBundle::class => ['all' => true],/\" config/bundles.php; composer config extra.runtime.disable_dotenv --json true; composer dump-autoload --no-dev -o --no-scripts --ignore-platform-req=ext-*; export APP_ENV=prod APP_DEBUG=0 APP_SECRET=x DATABASE_URL=sqlite:////tmp/x MAILER_DSN=null://null DEFAULT_URI=http://localhost; php bin/console importmap:install && php bin/console sass:build && php bin/console asset-map:compile && rm -rf var/cache var/dart-sass")
        self.links = Recipe.links | {"var/cache": f"/data/cache-{b.v}"}
        self.finish(b, r'''
chdir(dirname(__DIR__));
require dirname(__DIR__) . '/vendor/autoload.php';
$k = new App\Kernel('prod', false);
$app = new Symfony\Bundle\FrameworkBundle\Console\Application($k);
$app->setAutoExit(false);
$run = fn(array $a) => $app->run(new Symfony\Component\Console\Input\ArrayInput($a + ['--no-interaction' => true]));
wsos_cache('var/cache', fn() => $run(['command' => 'cache:clear']));
if (!is_file('/data/done')) {
    $run(['command' => 'doctrine:schema:create']) === 0 && $run(['command' => 'doctrine:fixtures:load', '--append' => true]) === 0 || exit(1);
    touch('/data/done');
}
''')

    def env(self, v):
        t = self.target
        url = "sqlite:////data/app.sqlite"
        if v == "p":
            url = f"postgresql://{self.name}:{self.pw}@{t.host}:5432/{self.name}?serverVersion=18&charset=utf8" + ("&sslmode=verify-full&sslrootcert=/etc/stand-ca.pem" if t.public else "")
        return {"APP_ENV": "prod", "APP_SECRET": self.pw, "DATABASE_URL": url, "MAILER_DSN": "null://null", "DEFAULT_URI": self.site, "APP_SHARE_DIR": "/data/var/share", "SITE_URL": self.site, "ADMIN_PASSWORD": "x"}

    def setup(self, s):
        s.http.jar.clear()
        s.http.headers |= {"Origin": s.http.base, "Referer": s.http.base + "/en/login"}
        a = s.http("GET", "/en/login")
        s.http("POST", "/en/login", form={"_username": "jane_admin", "_password": "kitten", "_csrf_token": a.find(r'name="_csrf_token"[^>]*value="([^"]*)"'), "_target_path": "/en/admin/post/"}).find("(Create a new post|/en/admin/post/new)")

    def main(self, s):
        s.http("GET", "/en/blog/").find("(Symfony)")
        self.write(s, f"Hello post {time.time_ns()}")  # заголовок не повторяется

    def write(self, s, mark):
        page = s.http("GET", "/en/admin/post/new", timeout=15)
        if "/login" in page.url:  # запрос без ответа базы стирает вход из сеанса
            self.setup(s)
            page = s.http("GET", "/en/admin/post/new", timeout=15)
        token = page.find(r'name="post\[_token\]"[^>]*value="([^"]*)"')
        a = s.http("POST", "/en/admin/post/new", form={"post[title]": mark, "post[summary]": "short text", "post[content]": "long enough content of the post", "post[publishedAt]": "2026-01-01 10:00", "post[tags]": "", "post[_token]": token}, timeout=15)
        assert "/new" not in a.url, "запись не принята: " + a.plain[:300]

    def has(self, s, mark):
        return s.http("GET", "/en/blog/posts/" + mark.lower().replace(" ", "-"), ok=None).status == 200
