"""Akaunting: счета через веб."""
from _php import PhpApp


class Recipe(PhpApp):
    versions = ("3.3.2", "3.3.3")
    links = {"storage": "/data/storage", "bootstrap/cache": "/data/bootstrap"}
    dirs = tuple("/data/storage/" + d for d in ("app/public", "app/uploads", "app/temp", "debugbar", "framework/cache/data", "framework/sessions", "framework/views", "logs")) + ("/data/bootstrap",)
    deny = "#^/(app|bootstrap|config|database|overrides|resources|routes|storage|tests)/|^/(modules|vendor)/.*\\.(?!(ico|gif|jpe?g|png|js|css|woff2?|eot|ttf|svg)$)|^/artisan#"
    php = ("memory_limit=384M",)
    memory = 448
    writable = True  # установщик пишет .env рядом с кодом
    names = 8000

    def build(self, b):
        b.unpack(f"https://github.com/akaunting/akaunting/releases/download/{b.v}/Akaunting_{b.v}-Stable.zip")
        # Файлы .env* в выпуск не идут, а установщик берёт образец.
        b.sh("cp $OUT/.env.example $OUT/_env")
        self.finish(b, r'''
chdir(dirname(__DIR__));
$e = fn($n) => getenv($n);
is_file('.env.example') || copy('_env', '.env.example');
if (!is_file('/data/done')) { putenv('APP_INSTALLED=false'); $_ENV['APP_INSTALLED'] = $_SERVER['APP_INSTALLED'] = 'false'; }
require 'bootstrap/autoload.php';
$app = require 'bootstrap/app.php';
$k = $app->make(Illuminate\Contracts\Console\Kernel::class);
$k->bootstrap();
$c = is_file('/data/done') ? ['migrate', ['--force' => true]] : ['install', ['--db-host' => $e('DB_HOST'), '--db-port' => $e('DB_PORT'), '--db-name' => $e('DB_NAME'), '--db-username' => $e('DB_USER'), '--db-password' => $e('DB_PASSWORD'), '--db-prefix' => 'ak_',
    '--company-name' => 'Stand', '--company-email' => 'c@example.com', '--admin-email' => 'r@example.com', '--admin-password' => $e('ADMIN_PASSWORD'), '--locale' => 'en-GB', '--no-interaction' => true]];
$code = $k->call(...$c); echo $c[0], ': ', $code, "\n", $k->output();
if (!$code) {
    // Мастер первого входа — страницы в обозревателе: стенду он не нужен.
    Illuminate\Support\Facades\DB::table('settings')->updateOrInsert(['company_id' => 1, 'key' => 'wizard.completed'], ['value' => 1]);
    touch('/data/done');
}
exit($code);
''')

    def env(self, v):
        return super().env(v) | {"APP_NAME": "Akaunting", "APP_ENV": "production", "APP_LOCALE": "en-GB", "APP_INSTALLED": "true", "APP_KEY": self.pw[:32], "APP_DEBUG": "false", "APP_URL": self.site, "DB_CONNECTION": "mysql", "DB_DATABASE": self.name,
                                 "DB_USERNAME": self.name, "DB_PREFIX": "ak_", "CACHE_DRIVER": "file", "SESSION_DRIVER": "file", "QUEUE_CONNECTION": "sync", "BROADCAST_DRIVER": "log", "LOG_CHANNEL": "stderr", "MAIL_MAILER": "log", "FIREWALL_ENABLED": "false", "MODEL_CACHE_ENABLED": "false"}

    def token(self, a):
        return a.find(r'"csrfToken":\s*"([^"]*)"')

    def setup(self, s):
        s.http.jar.clear()
        a = s.http("GET", "/auth/login", timeout=60)
        s.http("POST", "/auth/login", form={"_token": self.token(a), "email": "r@example.com", "password": s.admin}, headers={"X-Requested-With": "XMLHttpRequest"}, timeout=60)
        s.token = self.token(s.http("GET", "/1/common/items/create", ok=None, timeout=60))

    def main(self, s):
        self.write(s, "hello")
        a = s.http("GET", "/1/common/items?search=hello")
        assert "hello" in a.text, repr((a.status, len(a.text), a.text[-700:]))

    def write(self, s, mark):
        a = s.http("POST", "/1/common/items", form={"_token": s.token, "type": "product", "name": mark, "sale_information": "true", "purchase_information": "true", "sale_price": "5", "purchase_price": "3", "enabled": "1", "description": ""}, headers={"X-Requested-With": "XMLHttpRequest"}, timeout=15).json
        assert a["success"], str(a)[:300]

    def has(self, s, mark):
        return mark in s.http("GET", f"/1/common/items?search={mark}").text
