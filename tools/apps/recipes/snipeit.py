"""Snipe-IT: учёт имущества; записи — через формы, проверка — через его API по куке."""
import base64
import time
from _php import PhpApp


class Recipe(PhpApp):
    versions = ("8.8.6", "8.8.7")
    root = "public"
    links = {"storage": "/data/storage", "public/uploads": "/data/uploads", "bootstrap/cache": "/data/bootstrap"}
    dirs = tuple("/data/storage/" + d for d in ("app", "framework/cache/data", "framework/sessions", "framework/views", "logs", "private_uploads")) + ("/data/uploads", "/data/bootstrap")
    php = ("memory_limit=384M",)
    memory = 512

    def build(self, b):
        b.unpack(f"https://github.com/grokability/snipe-it/archive/refs/tags/v{b.v}.tar.gz", strip=1)
        self.composer(b, "composer install --no-dev --no-scripts --no-interaction --no-progress --optimize-autoloader --ignore-platform-reqs")
        b.sh("rm -rf $OUT/{tests,.github,node_modules,docker,sample_csvs}; mkdir $OUT/_orig; cp -a $OUT/storage $OUT/_orig/storage; cp -a $OUT/public/uploads $OUT/_orig/uploads")
        self.finish(b, r'''
$root = dirname(__DIR__);
foreach (['storage', 'uploads'] as $d) { wsos_copy("$root/_orig/$d", "/data/$d"); }
chdir($root);
require 'vendor/autoload.php';
$app = require 'bootstrap/app.php';
$k = $app->make(Illuminate\Contracts\Console\Kernel::class);
$k->bootstrap();
$run = function (string $c, array $a = []) use ($k) { $code = $k->call($c, $a); echo $c, ': ', $code, "\n", $code ? $k->output() : ''; if ($code) { exit($code); } };
$run('package:discover');
$run('migrate', ['--force' => true]);
if (!is_file('/data/storage/oauth-private.key')) { $run('passport:keys', ['--force' => true]); }
if (!App\Models\User::where('username', 'root1')->exists()) {
    $run('snipeit:create-admin', ['--first_name' => 'Root', '--last_name' => 'One', '--email' => 'r@example.com', '--username' => 'root1', '--password' => getenv('ADMIN_PASSWORD')]);
}
if (!App\Models\Setting::first()) {
    $s = new App\Models\Setting;
    foreach (['site_name' => 'Stand', 'alert_email' => 'r@example.com', 'alerts_enabled' => 0, 'pwd_secure_min' => 10, 'brand' => 1, 'locale' => 'en-US', 'default_currency' => 'USD', 'auto_increment_assets' => 1, 'per_page' => 20] as $n => $v) { $s->$n = $v; }
    $s->save() || exit(1);
}
''')

    def env(self, v):
        e = super().env(v)
        return e | {"APP_KEY": "base64:" + base64.b64encode(self.pw[:32].encode()).decode(), "APP_ENV": "production", "APP_URL": self.site, "APP_TRUSTED_PROXIES": "*", "APP_FORCE_TLS": "false",
                    "DB_CONNECTION": "mysql", "DB_DATABASE": self.name, "DB_USERNAME": self.name, "SESSION_DRIVER": "file", "CACHE_DRIVER": "file", "QUEUE_DRIVER": "sync",
                    "MAIL_MAILER": "log", "LOG_CHANNEL": "stderr", "SECURE_COOKIES": "false", "API_THROTTLE_PER_MINUTE": "100000", "LOGIN_MAX_ATTEMPTS": "1000"}

    def setup(self, s):
        s.http.jar.clear()
        t = s.http("GET", "/login").find(r'name="_token" value="([^"]*)"')
        s.http("POST", "/login", form={"_token": t, "username": "root1", "password": s.admin}, timeout=60)
        s.token = s.http("GET", "/manufacturers/create").find(r'name="_token" value="([^"]*)"')

    def main(self, s):
        mark = f"hello{time.time_ns()}"  # имя производителя уникально
        self.write(s, mark)
        assert self.has(s, mark)
        s.http("GET", "/").find("(Stand)")

    def write(self, s, mark):
        a = s.http("POST", "/manufacturers", form={"_token": s.token, "name": mark}, timeout=15)
        assert "/create" not in a.url, a.plain[:300]

    def has(self, s, mark):
        a = s.http("GET", f"/api/v1/manufacturers?search={mark}", headers={"X-CSRF-TOKEN": s.token, "Accept": "application/json", "X-Requested-With": "XMLHttpRequest"})
        return a.json["total"] > 0
