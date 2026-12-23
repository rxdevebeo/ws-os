"""MODX: страницы через обработчики панели управления."""
from _php import PhpApp


class Recipe(PhpApp):
    versions = ("3.2.1", "3.2.2")
    stored = ("/data/core-config/config.inc.php",)
    links = {"core/config": "/data/core-config", "core/cache": "/data/core-cache", "core/export": "/data/core-export", "core/packages": "/data/core-packages", "assets": "/data/assets", "core/components": "/data/core-components",
             "config.core.php": "/data/config.core.php", "manager/config.core.php": "/data/config.core.php", "connectors/config.core.php": "/data/config.core.php"}
    dirs = ("/data/core-config", "/data/core-cache", "/data/core-export", "/data/core-packages", "/data/assets", "/data/core-components")
    deny = "#^/(core|_stand)/|config\\.core\\.php$#"
    writable = True
    memory = 384

    def build(self, b):
        b.unpack(f"https://modx.s3.amazonaws.com/releases/{b.v}/modx-{b.v}-pl.zip", to="z")
        b.sh("cp -r z/modx-*/. $OUT/; mkdir -p $OUT/_stand; mv $OUT/setup $OUT/_stand/; mv $OUT/core/packages $OUT/_stand/packages; mkdir -p $OUT/core/config; cp -r $OUT/core/config $OUT/_stand/config; touch $OUT/_stand/version-$V")
        self.finish(b, r'''
$root = dirname(__DIR__);
$e = fn($n) => getenv($n);
$version = basename(glob(__DIR__ . '/version-*')[0]);
$conf = '/data/core-config/config.inc.php';
$new = !is_file($conf) || filesize($conf) < 100;
if (!$new && is_file("/data/$version")) { exit; }
$over = function ($from, $to) { foreach (array_diff(scandir($from), ['.', '..']) as $n) { is_dir("$from/$n") ? wsos_copy("$from/$n", "$to/$n") : copy("$from/$n", "$to/$n"); } };
$over(__DIR__ . '/packages', '/data/core-packages'); $over(__DIR__ . '/config', '/data/core-config');
$new && touch($conf);
file_put_contents('/data/config.core.php', "<?php\ndefine('MODX_CORE_PATH', '$root/core/');\ndefine('MODX_CONFIG_KEY', 'config');\n");
wsos_copy(__DIR__ . '/setup', $root . '/setup');
$host = parse_url($e('SITE_URL'), PHP_URL_HOST) . ':' . parse_url($e('SITE_URL'), PHP_URL_PORT);
$x = ['database_type' => 'mysql', 'database_server' => $e('DB_HOST') . ';port=' . $e('DB_PORT'), 'database' => $e('DB_NAME'), 'database_user' => $e('DB_USER'), 'database_password' => $e('DB_PASSWORD'), 'database_connection_charset' => 'utf8mb4', 'database_charset' => 'utf8mb4', 'database_collation' => 'utf8mb4_general_ci', 'table_prefix' => 'modx_',
    'https_port' => '443', 'http_host' => $host, 'cache_disabled' => '0', 'inplace' => '1', 'unpacked' => '0', 'language' => 'en', 'cmsadmin' => 'root1', 'cmspassword' => $e('ADMIN_PASSWORD'), 'cmsadminemail' => 'r@example.com', 'core_path' => "$root/core/", 'context_mgr_path' => "$root/manager/", 'context_mgr_url' => '/manager/',
    'context_connectors_path' => "$root/connectors/", 'context_connectors_url' => '/connectors/', 'context_web_path' => "$root/", 'context_web_url' => '/', 'remove_setup_directory' => '0'];
$xml = '<modx>'; foreach ($x as $k => $v) { $xml .= "<$k>" . htmlspecialchars($v) . "</$k>"; }
file_put_contents('/tmp/config.xml', $xml . '</modx>');
$argv = $_SERVER['argv'] = ['index.php', '--installmode=' . ($new ? 'new' : 'upgrade'), '--config=/tmp/config.xml', '--core_path=' . $root . '/core/'];
$_SERVER['argc'] = $argc = count($argv);
chdir($root . '/setup');
register_shutdown_function(function () use ($conf, $version) { if (filesize($conf) < 100) { exit(1); } touch("/data/$version"); });
require $root . '/setup/index.php';
''')

    def call(self, s, action, **form):
        a = s.http("POST", "/connectors/index.php", form={"action": action, "HTTP_MODAUTH": s.token, **form}, headers={"modAuth": s.token}, timeout=30).json
        assert a.get("success"), a
        return a

    def setup(self, s):
        s.http.jar.clear()
        s.http("GET", "/manager/")
        a = s.http("POST", "/manager/", form={"login_context": "mgr", "modahsh": "", "returnUrl": "/manager/", "username": "root1", "password": s.admin, "login": "1"}, timeout=60)
        s.token = a.find(r'(?:auth|siteId|HTTP_MODAUTH)["\']?\s*[:=]\s*["\'](modx[0-9a-f._]+)')

    def main(self, s):
        self.write(s, "hello")
        s.http("GET", "/").find("(<html)")

    def write(self, s, mark):
        self.call(s, "Resource/Create", pagetitle=mark, alias=mark, published="1", template="1", context_key="web", content="text of " + mark, class_key="MODX\\Revolution\\modDocument", content_type="1", parent="0", richtext="1", searchable="1", cacheable="1")

    def has(self, s, mark):
        return self.call(s, "Search/Search", query=mark).get("total", 0) >= 1 if False else mark in s.http("POST", "/connectors/index.php", form={"action": "Resource/GetList", "HTTP_MODAUTH": s.token, "limit": "2000", "sort": "id", "dir": "DESC"}, headers={"modAuth": s.token}).text
