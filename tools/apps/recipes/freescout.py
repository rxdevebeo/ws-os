"""FreeScout: почтовые ящики через панель управления."""
import time
from _php import PhpApp


class Recipe(PhpApp):
    versions = ("1.8.255", "1.8.256")
    root = "public"
    links = {"storage": "/data/storage", "_env": "/data/env", "bootstrap/cache": "/data/bootstrap", "public/css/builds": "/data/css", "public/js/builds": "/data/js", "public/storage": "/data/storage/app/public", "public/modules": "/data/modules", "Modules": "/data/Modules"}
    dirs = tuple("/data/storage/" + d for d in ("app/public", "app/attachment", "app/updater", "framework/cache/data", "framework/sessions", "framework/views", "logs")) + ("/data/bootstrap", "/data/css", "/data/js", "/data/modules", "/data/Modules")

    def build(self, b):
        b.unpack(f"https://github.com/freescout-help-desk/freescout/archive/refs/tags/{b.v}.tar.gz", strip=1)
        # Файлы .env в выпуск не попадают: настройки — под своим именем.
        boot = b.out / "bootstrap/app.php"
        boot.write_text(boot.read_text().replace("return $app;", "$app->loadEnvironmentFrom('_env');\nreturn $app;"))
        self.finish(b, r'''
chdir(dirname(__DIR__));
$e = fn($n) => getenv($n);
$key = 'base64:' . base64_encode(substr(hash('sha256', $e('DB_PASSWORD'), true), 0, 32));
file_put_contents('/data/env', "APP_KEY=$key\nAPP_URL={$e('SITE_URL')}\nAPP_ENV=production\nAPP_FORCE_HTTPS=false\nDB_CONNECTION=mysql\nDB_HOST={$e('DB_HOST')}\nDB_PORT={$e('DB_PORT')}\nDB_DATABASE={$e('DB_NAME')}\nDB_USERNAME={$e('DB_USER')}\nDB_PASSWORD={$e('DB_PASSWORD')}\nLOG_CHANNEL=errorlog\n");
require 'vendor/autoload.php';
$app = require 'bootstrap/app.php';
$k = $app->make(Illuminate\Contracts\Console\Kernel::class);
$k->bootstrap();
$k->call('migrate', ['--force' => true]);
echo $k->output();
if (!App\User::where('email', 'r@example.com')->exists()) {
    $k->call('freescout:create-user', ['--role' => 'admin', '--firstName' => 'Root', '--lastName' => 'One', '--email' => 'r@example.com', '--password' => $e('ADMIN_PASSWORD'), '--no-interaction' => true]);
    echo $k->output();
}
touch('/data/storage/.installed');
''')

    def token(self, a):
        return a.find(r'name="_token" value="([^"]*)"')

    def setup(self, s):
        s.http.jar.clear()
        s.http("POST", "/login", form={"_token": self.token(s.http("GET", "/login")), "email": "r@example.com", "password": s.admin})
        s.token = self.token(s.http("GET", "/mailbox/new"))

    def main(self, s):
        mark = f"hello{time.time_ns()}"  # адрес ящика второй раз не принимается
        self.write(s, mark)
        s.http("GET", "/mailboxes").find(f"({mark})")

    def write(self, s, mark):
        a = s.http("POST", "/mailbox/new", form={"_token": s.token, "email": mark + "@example.com", "name": mark, "users[]": "1"}, timeout=15)
        assert "/mailbox/new" not in a.url, a.plain[:300]

    def has(self, s, mark):
        return mark in s.http("GET", "/mailboxes").text
