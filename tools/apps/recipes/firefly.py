"""Firefly III: метки через веб."""
import time
from _php import PhpApp


class Recipe(PhpApp):
    public = True
    versions = ("6.4.22", "6.4.23")
    services = ("pg",)
    root = "public"
    links = {"storage": "/data/storage", "bootstrap/cache": "/data/bootstrap"}
    dirs = tuple("/data/storage/" + d for d in ("app/public", "build", "database", "debugbar", "export", "framework/cache/data", "framework/sessions", "framework/views/v1", "framework/views/v2", "framework/views/twig", "logs", "upload")) + ("/data/bootstrap",)
    php = ("memory_limit=384M",)
    memory = 512

    def build(self, b):
        b.unpack(f"https://github.com/firefly-iii/firefly-iii/releases/download/v{b.v}/FireflyIII-v{b.v}.tar.gz")
        self.finish(b, r'''
chdir(dirname(__DIR__));
if (getenv('DB_CONNECTION') === 'sqlite') { is_file('/data/storage/database/database.sqlite') || touch('/data/storage/database/database.sqlite'); }
require 'vendor/autoload.php';
$app = require 'bootstrap/app.php';
$k = $app->make(Illuminate\Contracts\Console\Kernel::class);
$k->bootstrap();
foreach ([['migrate', ['--force' => true, '--seed' => true]], ['firefly-iii:upgrade-database', []], ['firefly-iii:correct-database', []], ['firefly-iii:laravel-passport-keys', []]] as [$c, $a]) {
    $code = $k->call($c, $a); echo $c, ': ', $code, "\n", $code ? $k->output() : '';
    if ($code) { exit($code); }
}
''')

    def env(self, v):
        t = self.target
        e = {"APP_KEY": self.pw[:32], "APP_ENV": "production", "APP_URL": self.site, "TRUSTED_PROXIES": "**", "LOG_CHANNEL": "stdout", "CACHE_DRIVER": "file", "SESSION_DRIVER": "file", "SITE_OWNER": "r@example.com", "MAIL_MAILER": "log",
             "DB_CONNECTION": "sqlite", "DB_DATABASE": "/data/storage/database/database.sqlite", "SITE_URL": self.site, "ADMIN_PASSWORD": "x", "ENABLE_EXTERNAL_MAP": "false"}
        if v == "p":
            e |= {"DB_CONNECTION": "pgsql", "DB_HOST": t.host, "DB_PORT": "5432", "DB_DATABASE": self.name, "DB_USERNAME": self.name, "DB_PASSWORD": self.pw}
            if t.public:
                e |= {"PGSQL_SSL_MODE": "verify-full", "PGSQL_SSL_ROOT_CERT": "/etc/stand-ca.pem"}
        return e

    def token(self, a):
        return a.find(r'name="_token" value="([^"]*)"')

    def setup(self, s):
        s.http.jar.clear()
        who = {"email": "r@example.com", "password": s.admin}
        if not s.memo.get("ready"):
            a = s.http("GET", "/register")
            s.http("POST", "/register", form=who | {"_token": self.token(a), "password_confirmation": s.admin}, timeout=60)
            s.memo["ready"] = 1
            s.http.jar.clear()
        s.http("POST", "/login", form=who | {"_token": self.token(s.http("GET", "/login"))}, timeout=60)
        s.token = self.token(s.http("GET", "/tags/create"))

    def main(self, s):
        self.write(s, f"hello{time.time_ns()}")  # метка не повторяется
        s.http("GET", "/").find("(Firefly)")

    def write(self, s, mark):
        a = s.http("POST", "/tags/store", form={"_token": s.token, "tag": mark, "date": "", "description": "", "tag_position_has_tag": "false"}, timeout=15)
        assert "/tags/create" not in a.url, a.plain[:300]

    def has(self, s, mark):
        return mark in s.http("GET", "/tags").text
