"""Mautic: контакты через API; cron — заданиями по расписанию."""
import base64
from _php import PhpApp


class Recipe(PhpApp):
    versions = ("7.2.4", "7.3.0")
    stored = ("/data/config/local.php",)
    links = {"config": "/data/config", "var": "/data/var", "media/files": "/data/media/files", "media/images": "/data/media/images"}
    dirs = ("/data/config", "/data/var", "/data/media")
    deny = "#^/(app/(?!.*/Assets/)|config|var|bin|vendor|plugins/.*\\.php|themes/.*\\.twig|translations)#"
    php = ("memory_limit=512M", "variables_order=EGPCS")
    memory = 640
    names = 30000

    def build(self, b):
        b.unpack(f"https://github.com/mautic/mautic/releases/download/{b.v}/{b.v}.zip")
        b.sh("mkdir $OUT/_orig; for d in files images; do cp -a $OUT/media/$d $OUT/_orig/$d; done; cp $OUT/.env $OUT/_env; sed -i \"s#'/.env', null#'/_env', null#\" $OUT/app/config/bootstrap.php; grep -q '/_env' $OUT/app/config/bootstrap.php")  # файлы .env* в выпуск не идут
        self.finish(b, r'''
$root = dirname(__DIR__);
foreach (['files', 'images'] as $d) { wsos_copy("$root/_orig/$d", "/data/media/$d"); }
chdir($root);
define('MAUTIC_ROOT_DIR', $root);
define('IN_MAUTIC_CONSOLE', 1);
set_time_limit(0);
require 'app/config/bootstrap.php';
$e = fn($n) => getenv($n);
$run = function (array $a) {
    $app = new Symfony\Bundle\FrameworkBundle\Console\Application(new AppKernel('prod', false));
    $app->setAutoExit(false);
    $code = $app->run(new Symfony\Component\Console\Input\ArrayInput($a + ['--no-interaction' => true]));
    echo $a['command'], ': ', $code, "\n";
    $code && exit($code);
};
if (!is_file('/data/done')) {
    $run(['command' => 'mautic:install', 'site_url' => $e('SITE_URL'), '--force' => true, '--db_driver' => 'pdo_mysql', '--db_host' => $e('DB_HOST'), '--db_port' => $e('DB_PORT'), '--db_name' => $e('DB_NAME'), '--db_user' => $e('DB_USER'), '--db_password' => $e('DB_PASSWORD'),
        '--admin_firstname' => 'R', '--admin_lastname' => 'S', '--admin_username' => 'root1', '--admin_email' => 'r@example.com', '--admin_password' => $e('ADMIN_PASSWORD')]);
    $c = file_get_contents('/data/config/local.php');
    file_put_contents('/data/config/local.php', preg_replace('/\);\s*$/', "\t'api_enabled' => true,\n\t'api_enable_basic_auth' => true,\n);\n", $c));
    touch('/data/done');
} else { $run(['command' => 'doctrine:migrations:migrate']); }
$run(['command' => 'cache:clear']);
''')

    def setup(self, s):
        s.http.headers["Authorization"] = "Basic " + base64.b64encode(f"root1:{s.admin}".encode()).decode()

    def main(self, s):
        self.write(s, "hello")
        assert self.has(s, "hello")
        s.http("GET", "/s/login").find("(<html)")

    def write(self, s, mark):
        s.http("POST", "/api/contacts/new", {"firstname": "A", "lastname": mark}, timeout=15)

    def has(self, s, mark):
        return int(s.http("GET", f"/api/contacts?search={mark}").json["total"]) > 0
