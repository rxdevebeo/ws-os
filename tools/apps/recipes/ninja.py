"""Invoice Ninja: клиенты через API."""
from _php import PhpApp


class Recipe(PhpApp):
    versions = ("5.14.0", "5.14.1")
    services = ("mariadb",)
    root = "public"
    links = {"storage": "/data/storage", "bootstrap/cache": "/data/bootstrap", "public/storage": "/data/storage/app/public"}
    dirs = tuple("/data/storage/" + d for d in ("app/public", "framework/cache/data", "framework/sessions", "framework/views", "logs")) + ("/data/bootstrap",)
    php = ("memory_limit=384M",)
    memory = 512
    names = 8000

    def build(self, b):
        b.unpack(f"https://github.com/invoiceninja/invoiceninja/releases/download/v{b.v}/invoiceninja.tar.gz")
        self.finish(b, r'''
chdir(dirname(__DIR__));
require 'vendor/autoload.php';
$app = require 'bootstrap/app.php';
$k = $app->make(Illuminate\Contracts\Console\Kernel::class);
$k->bootstrap();
// Снимок схемы Laravel грузит программой mysql, а запускать программы здесь нельзя.
$db = Illuminate\Support\Facades\DB::connection();
if (!$db->getSchemaBuilder()->hasTable('migrations')) {
    $my = new mysqli(getenv('DB_HOST'), getenv('DB_USER'), getenv('DB_PASSWORD'), getenv('DB_NAME'), (int)getenv('DB_PORT'));
    $my->multi_query(file_get_contents('database/schema/mysql-schema.sql'));
    do { if ($x = $my->store_result()) { $x->free(); } } while ($my->more_results() && $my->next_result());
    $my->close();
    echo "schema: ", count($db->getSchemaBuilder()->getTables()), "\n";
}
$list = [['migrate', ['--force' => true]]];
if (!is_file('/data/done')) { array_push($list, ['db:seed', ['--force' => true]], ['ninja:create-account', ['--email' => 'r@example.com', '--password' => getenv('ADMIN_PASSWORD')]]); }
foreach ($list as [$c, $a]) {
    try { $code = $k->call($c, $a); } catch (Throwable $e) { echo $c, ': ', $e->getMessage(), "\n"; exit(1); }
    echo $c, ': ', $code, "\n", $code ? $k->output() : '';
    if ($code) { exit($code); }
}
touch('/data/done');
''')

    def env(self, v):
        return super().env(v) | {"APP_KEY": self.pw[:32], "APP_ENV": "production", "APP_URL": self.site, "APP_DEBUG": "false", "DB_CONNECTION": "mysql", "DB_DATABASE": self.name, "DB_USERNAME": self.name, "MULTI_DB_ENABLED": "false", "TRUSTED_PROXIES": "*",
                                 "QUEUE_CONNECTION": "sync", "CACHE_DRIVER": "file", "SESSION_DRIVER": "file", "BROADCAST_DRIVER": "log", "LOG_CHANNEL": "stderr", "MAIL_MAILER": "log", "NINJA_ENVIRONMENT": "selfhost", "PDF_GENERATOR": "simulator", "IS_DOCKER": "true", "REQUIRE_HTTPS": "false", "SCOUT_DRIVER": "null"}

    def setup(self, s):
        s.http.headers["X-Requested-With"] = "XMLHttpRequest"
        a = s.http("POST", "/api/v1/login", {"email": "r@example.com", "password": s.admin}, timeout=60).json
        s.http.headers["X-API-TOKEN"] = a["data"][0]["token"]["token"]

    def main(self, s):
        self.write(s, "hello")
        c = s.http("GET", "/api/v1/clients?filter=hello").json["data"][0]["id"]
        s.http("POST", "/api/v1/invoices", {"client_id": c, "line_items": [{"product_key": "x", "quantity": 2, "cost": 21}]}, timeout=60)
        s.http("GET", "/").find("(<html|<!DOCTYPE html|<!doctype html)")

    def write(self, s, mark):
        s.http("POST", "/api/v1/clients", {"name": mark}, timeout=15)

    def has(self, s, mark):
        return any(c["name"] == mark for c in s.http("GET", f"/api/v1/clients?filter={mark}").json["data"])
