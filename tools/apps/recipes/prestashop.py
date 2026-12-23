"""PrestaShop: производители через веб-службу."""
import base64
from _php import PhpApp

# Модули и темы — часть выпуска: их код находит соседей по __DIR__, а по ссылке
# в /data это был бы другой каталог. Установки модулей из панели нет.
KEEP = ("var", "cache", "img", "upload", "download", "log", "config/xml", "config/themes", "themes/classic/assets/cache", "themes/hummingbird/assets/cache")
FILES = ("app/config/parameters.php", "app/config/parameters.yml", ".htaccess", "robots.txt")


class Recipe(PhpApp):
    versions = ("9.2.1", "9.2.2")
    usual = r"write to /app/prestashop/vendor/symfony/cache/.* refused"  # свои файлы — замки: открывает r+, затем r
    stored = ("/data/shop/parameters.php",)
    links = {p: "/data/shop/" + p.replace("/", "_") for p in KEEP} | {p: "/data/shop/" + p.rsplit("/", 1)[-1].lstrip(".") for p in FILES}
    dirs = ("/data/shop",)
    deny = "#^/(var|config|app|src|vendor|classes|bin|download|log|tests|_stand)/|^/[^/]+\\.(yml|json|lock)$#"
    php = ("memory_limit=512M", "max_input_vars=5000")
    memory = 640
    names = 60000
    writable = True

    def build(self, b):
        b.sh("mkdir z")
        b.unpack("https://api.prestashop-project.org/assets/prestashop-classic/" + {"9.2.1": "9.2.1-6.1", "9.2.2": "9.2.2-7.0"}[b.v] + "/prestashop.zip", to="z")
        b.sh("unzip -qo z/prestashop.zip -d $OUT; mkdir -p $OUT/_stand/keep; mv $OUT/install $OUT/_stand/; mv $OUT/.env $OUT/_env; grep -rlF --include=*.php --include=console \"/.env'\" $OUT/index.php $OUT/admin $OUT/bin $OUT/app $OUT/config $OUT/_stand/install | xargs sed -i \"s#/\\.env'#/_env'#\"; grep -q /_env $OUT/_stand/install/init.php; grep -q /_env $OUT/index.php; mv $OUT/admin $OUT/panel1; mkdir -p $OUT/var $OUT/log $OUT/config/themes; "
             + "; ".join(f"mkdir -p $OUT/{p}; mv $OUT/{p} $OUT/_stand/keep/{p.replace('/', '_')}" for p in KEEP))
        # Установщик качает переводы и на английский; у задания выхода в интернет нет.
        b.sh("""mkdir -p $OUT/_stand/packs; for x in translations:sf mails:emails; do curl -sSfL -o $OUT/_stand/packs/${x#*:}-en-US.zip https://i18n.prestashop-project.org/${x%:*}/$V/en-US/en-US.zip || [ $x != translations:sf ]; done
sed -i 's|^        // 3 attempts to download the language pack|        if (is_file(_PS_ROOT_DIR_ . "/_stand/packs/$type-$locale.zip")) { return copy(_PS_ROOT_DIR_ . "/_stand/packs/$type-$locale.zip", $file); }|' $OUT/classes/Language.php; grep -q _stand $OUT/classes/Language.php""")
        self.finish(b, r'''
$root = dirname(__DIR__);
$e = fn($n) => getenv($n);
wsos_copy(__DIR__ . '/keep', '/data/shop');
$mark = '/data/shop/done';
$version = md5_file(__DIR__ . '/install/install_version.php');
if (is_file($mark)) {
    if (file_get_contents($mark) === $version) { exit; }
    foreach (glob('/data/shop/var/cache/*') as $d) { $rm = function ($p) use (&$rm) { if (is_dir($p) && !is_link($p)) { foreach (array_diff(scandir($p), ['.', '..']) as $n) { $rm("$p/$n"); } rmdir($p); } else { unlink($p); } }; $rm($d); }
    file_put_contents($mark, $version);
    exit;
}
wsos_copy(__DIR__ . '/install', $root . '/install');
symlink($root . '/panel1', $root . '/admin'); // установщик ищет панель под прежним именем
register_shutdown_function(function () use ($e, $mark, $version) {
    if (!is_file('/data/shop/parameters.php')) { echo "магазин не установлен\n"; exit(1); }
    $m = new mysqli($e('DB_HOST'), $e('DB_USER'), $e('DB_PASSWORD'), $e('DB_NAME'), (int) $e('DB_PORT'));
    $m->query("UPDATE ps_configuration SET value = '1' WHERE name = 'PS_WEBSERVICE'"); $m->affected_rows || $m->query("INSERT INTO ps_configuration (name, value, date_add, date_upd) VALUES ('PS_WEBSERVICE', '1', now(), now())");
    $m->query("INSERT INTO ps_webservice_account (`key`, description, class_name, is_module, module_name, active) VALUES ('" . strtoupper(md5($e('DB_PASSWORD'))) . "', 'stand', 'WebserviceRequest', 0, NULL, 1)");
    $id = $m->insert_id;
    $m->query("INSERT INTO ps_webservice_account_shop VALUES ($id, 1)");
    foreach (['GET', 'POST', 'HEAD'] as $x) { $m->query("INSERT INTO ps_webservice_permission (resource, method, id_webservice_account) VALUES ('manufacturers', '$x', $id)"); }
    echo $m->error;
    file_put_contents($mark, $version);
    exit(0); // переименовать каталог панели установщик не смог: он неизменяем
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
