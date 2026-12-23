"""PrestaShop: производители через веб-службу."""
import base64
from _php import PhpApp

KEEP = ("var", "cache", "img", "upload", "download", "log", "translations", "mails", "config", "app/config", "modules", "themes")


class Recipe(PhpApp):
    versions = ("9.2.1", "9.2.2")
    links = {p: "/data/shop/" + p.replace("/", "_") for p in KEEP} | {".htaccess": "/data/shop/htaccess", "robots.txt": "/data/shop/robots.txt"}
    dirs = ("/data/shop",)
    deny = "#^/(var|config|app|src|vendor|classes|bin|download|log|tests|_stand)/|^/[^/]+\\.(yml|json|lock)$#"
    php = ("memory_limit=512M", "max_input_vars=5000")
    memory = 640
    names = 60000
    writable = True

    def build(self, b):
        b.sh("mkdir z")
        b.unpack("https://api.prestashop-project.org/assets/prestashop-classic/" + {"9.2.1": "9.2.1-6.1", "9.2.2": "9.2.2-7.0"}[b.v] + "/prestashop.zip", to="z")
        b.sh("unzip -qo z/prestashop.zip -d $OUT; mkdir -p $OUT/_stand/keep; mv $OUT/install $OUT/_stand/; mv $OUT/admin $OUT/panel1; mkdir -p $OUT/var $OUT/log; "
             + "; ".join(f"mv $OUT/{p} $OUT/_stand/keep/{p.replace('/', '_')}" for p in KEEP) + "; find $OUT/_stand/keep -name '*.php' -path '*/modules/*' | wc -l")
        self.finish(b, r'''
$root = dirname(__DIR__);
$e = fn($n) => getenv($n);
wsos_copy(__DIR__ . '/keep', '/data/shop');
$mark = '/data/shop/done';
$version = md5_file(__DIR__ . '/install/install_version.php');
if (is_file($mark)) {
    if (file_get_contents($mark) === $version) { exit; }
    // Новая версия: код модулей и тем — из выпуска, данные магазина остаются.
    $over = function ($from, $to) use (&$over) { is_dir($to) || mkdir($to, 0755, true); foreach (array_diff(scandir($from), ['.', '..']) as $n) { is_dir("$from/$n") ? $over("$from/$n", "$to/$n") : copy("$from/$n", "$to/$n"); } };
    $over(__DIR__ . '/keep/modules', '/data/shop/modules'); $over(__DIR__ . '/keep/themes', '/data/shop/themes');
    foreach (glob('/data/shop/var/cache/*') as $d) { exec('true'); $rm = function ($p) use (&$rm) { if (is_dir($p) && !is_link($p)) { foreach (array_diff(scandir($p), ['.', '..']) as $n) { $rm("$p/$n"); } rmdir($p); } else { unlink($p); } }; $rm($d); }
    file_put_contents($mark, $version);
    exit;
}
wsos_copy(__DIR__ . '/install', $root . '/install');
register_shutdown_function(function () use ($e, $mark, $version) {
    if (!is_file('/data/shop/app_config/parameters.php')) { echo "магазин не установлен\n"; exit(1); }
    $m = new mysqli($e('DB_HOST'), $e('DB_USER'), $e('DB_PASSWORD'), $e('DB_NAME'), (int) $e('DB_PORT'));
    $m->query("UPDATE ps_configuration SET value = '1' WHERE name = 'PS_WEBSERVICE'"); $m->affected_rows || $m->query("INSERT INTO ps_configuration (name, value, date_add, date_upd) VALUES ('PS_WEBSERVICE', '1', now(), now())");
    $m->query("INSERT INTO ps_webservice_account (`key`, description, class_name, is_module, module_name, active) VALUES ('" . strtoupper(md5($e('DB_PASSWORD'))) . "', 'stand', 'WebserviceRequest', 0, NULL, 1)");
    $id = $m->insert_id;
    $m->query("INSERT INTO ps_webservice_account_shop VALUES ($id, 1)");
    foreach (['GET', 'POST', 'HEAD'] as $x) { $m->query("INSERT INTO ps_webservice_permission (resource, method, id_webservice_account) VALUES ('manufacturers', '$x', $id)"); }
    echo $m->error;
    file_put_contents($mark, $version);
});
$host = parse_url($e('SITE_URL'), PHP_URL_HOST) . ':' . parse_url($e('SITE_URL'), PHP_URL_PORT);
$argv = $_SERVER['argv'] = ['index_cli.php', "--domain=$host", "--db_server={$e('DB_HOST')}:{$e('DB_PORT')}", "--db_name={$e('DB_NAME')}", "--db_user={$e('DB_USER')}", "--db_password={$e('DB_PASSWORD')}", '--db_create=0', '--db_clear=0', '--name=Stand', '--email=r@example.com', "--password={$e('ADMIN_PASSWORD')}", '--language=en', '--country=us', '--ssl=0', '--rewrite=0', '--fixtures=0', '--send_email=0'];
$_SERVER['argc'] = $argc = count($argv);
chdir($root . '/install');
require $root . '/install/index_cli.php';
''')

    def setup(self, s):
        import hashlib
        s.http.headers["Authorization"] = "Basic " + base64.b64encode((hashlib.md5(self.pw.encode()).hexdigest().upper() + ":").encode()).decode()

    def main(self, s):
        s.http("GET", "/", timeout=90).find("(prestashop|Stand)")
        self.write(s, "hello")

    def write(self, s, mark):
        s.http("POST", "/webservice/dispatcher.php?url=manufacturers", raw=f'<?xml version="1.0"?><prestashop><manufacturer><active>1</active><name>{mark}</name></manufacturer></prestashop>'.encode(), headers={"Content-Type": "text/xml"}, timeout=30)

    def has(self, s, mark):
        return "<manufacturer " in s.http("GET", f"/webservice/dispatcher.php?url=manufacturers&filter[name]={mark}").text
