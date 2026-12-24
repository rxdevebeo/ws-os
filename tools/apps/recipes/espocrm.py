"""EspoCRM: контакты через REST."""
import base64
from _php import PhpApp


class Recipe(PhpApp):
    versions = ("10.1.7", "10.1.8")
    root = "public"
    stored = ("/data/data/config.php", "/data/data/config-internal.php",)
    links = {"data": "/data/data", "custom": "/data/custom", "client/custom": "/data/client-custom", "public/client": "../client"}
    dirs = ("/data/data", "/data/custom", "/data/client-custom")
    # Интерфейс REST — отдельная точка входа.
    rules = "if (str_starts_with($path, '/api/v1/')) { $_SERVER['REDIRECT_URL'] = $path; $path = '/api/v1/index.php'; }"
    php = ("memory_limit=256M",)
    names = 20000
    kinds = ("tpl",)          # шаблоны интерфейса разбирает браузер

    def build(self, b):
        b.unpack(f"https://github.com/espocrm/espocrm/releases/download/{b.v}/EspoCRM-{b.v}.zip", to="x")
        b.sh("cp -a x/EspoCRM-$V/. $OUT/; mkdir $OUT/_orig; cp -a $OUT/custom $OUT/_orig/custom; cp -a $OUT/client/custom $OUT/_orig/client-custom; cp -a $OUT/data $OUT/_orig/data")
        self.finish(b, r'''
$root = dirname(__DIR__);
foreach (['data', 'custom', 'client-custom'] as $d) { wsos_copy("$root/_orig/$d", "/data/$d"); }
chdir($root);
require 'bootstrap.php';
$e = fn($n) => getenv($n);
// Штатный запуск команды кончается exit: здесь команды идут подряд.
$run = function (string ...$a) {
    echo $a[0], ' ', $a[1] ?? '', ': ';
    $app = new Espo\Core\Application();
    $code = $app->getContainer()->getByClass(Espo\Core\InjectableFactory::class)->create(Espo\Core\Console\CommandManager::class)->run(['command.php', ...$a]);
    echo $code, "\n";
    if ($code) { exit($code); }
};
if (!is_file('/data/done')) {
    $run('config:populate');
    foreach (['platform' => 'Mysql', 'host' => $e('DB_HOST'), 'port' => $e('DB_PORT'), 'dbname' => $e('DB_NAME'), 'user' => $e('DB_USER'), 'password' => $e('DB_PASSWORD')] as $k => $v) { $run('config:set', "database.$k", $v); }
    $run('rebuild');
    $run('create-admin-user', 'root1');
    $app = new Espo\Core\Application();
    $app->setupSystemUser();
    $em = $app->getContainer()->getByClass(Espo\ORM\EntityManager::class);
    $u = $em->getRDBRepository('User')->where(['userName' => 'root1'])->findOne() ?: exit(1);
    $u->set('password', $app->getContainer()->getByClass(Espo\Core\InjectableFactory::class)->create(Espo\Core\Utils\PasswordHash::class)->hash($e('ADMIN_PASSWORD')));
    $em->saveEntity($u);
    $run('config:set', 'siteUrl', $e('SITE_URL'));
    $run('config:set', 'language', 'en_US');
    $run('populate-scheduled-jobs');
    $run('config:set', 'isInstalled', 'true', '--type=bool');
    touch('/data/done');
} else { $run('migrate'); }
$run('rebuild');
''')

    def setup(self, s):
        s.http.headers["Authorization"] = "Basic " + base64.b64encode(f"root1:{s.admin}".encode()).decode()
        s.http.headers["Espo-Authorization"] = base64.b64encode(f"root1:{s.admin}".encode()).decode()

    def main(self, s):
        self.write(s, "hello")
        s.http("GET", "/").find("(<html|<!DOCTYPE html|<!doctype html)")
        assert self.has(s, "hello")

    def write(self, s, mark):
        s.http("POST", "/api/v1/Contact", {"lastName": mark, "skipDuplicateCheck": True}, headers={"X-Skip-Duplicate-Check": "true"}, timeout=15)

    def has(self, s, mark):
        return s.http("GET", f"/api/v1/Contact?where%5B0%5D%5Btype%5D=equals&where%5B0%5D%5Battribute%5D=lastName&where%5B0%5D%5Bvalue%5D={mark}").json["total"] > 0
