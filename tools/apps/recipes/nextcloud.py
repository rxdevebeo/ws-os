"""Nextcloud: файлы по WebDAV; у p — кэш и замки в Valkey."""
import base64
from _php import PhpApp


class Recipe(PhpApp):
    versions = ("35.0.3", "35.0.4")
    services = ("mariadb", "valkey")
    stored = ("/data/config/config.php",)
    links = {"config": "/data/config"}
    dirs = ("/data/config", "/data/files", "/data/apps")
    deny = "#^/(config|data|lib|3rdparty|templates|build|tests|console|occ|autotest|indie|db_|issue)(/|$)#"
    php = ("memory_limit=512M", "apc.enable_cli=1", "output_buffering=0")
    memory = 640
    names = 20000

    def build(self, b):
        b.unpack(f"https://download.nextcloud.com/server/releases/nextcloud-{b.v}.tar.bz2", strip=1)
        self.finish(b, r'''
$e = fn($n) => getenv($n);
$root = dirname(__DIR__);
chdir($root);
$extra = ['trusted_domains' => ['10.78.1.10', '10.78.1.11', '127.0.0.1'], 'trusted_proxies' => ['127.0.0.1'], 'overwrite.cli.url' => $e('SITE_URL'), 'updatechecker' => false, 'appstoreenabled' => false, 'log_type' => 'errorlog', 'check_for_working_htaccess' => false, 'connectivity_check_domains' => [], 'has_internet_connection' => false];
if ($e('REDIS_HOST')) {
    $tls = $e('DB_CA') ? ['ssl_context' => ['cafile' => $e('DB_CA'), 'verify_peer' => true]] : [];
    $extra += ['memcache.local' => '\OC\Memcache\APCu', 'memcache.distributed' => '\OC\Memcache\Redis', 'memcache.locking' => '\OC\Memcache\Redis',
        'redis' => ['host' => ($e('DB_CA') ? 'tls://' : '') . $e('REDIS_HOST'), 'port' => (int) $e('REDIS_PORT'), 'password' => $e('REDIS_PASSWORD'), 'dbindex' => (int) $e('REDIS_DB'), 'timeout' => 5] + $tls];
}
file_put_contents('/data/config/stand.config.php', '<?php $CONFIG = ' . var_export($extra, true) . ';');
$done = is_file('/data/config/config.php') && str_contains(file_get_contents('/data/config/config.php'), "'installed' => true");
$argv = $_SERVER['argv'] = $done ? ['occ', 'upgrade', '--no-interaction'] : ['occ', 'maintenance:install', '--no-interaction', '--database', 'mysql', '--database-host', $e('DB_HOST') . ':' . $e('DB_PORT'), '--database-name', $e('DB_NAME'),
    '--database-user', $e('DB_USER'), '--database-pass', $e('DB_PASSWORD'), '--admin-user', 'root1', '--admin-pass', $e('ADMIN_PASSWORD'), '--data-dir', '/data/files'];
$_SERVER['argc'] = $argc = count($argv);
register_shutdown_function(fn() => print("nextcloud: готово\n"));
require $root . '/console.php';
''')

    def env(self, v):
        e = super().env(v)
        if v == "p":
            t = self.target
            e |= {"REDIS_HOST": t.host, "REDIS_PORT": str(t.port("valkey")), "REDIS_PASSWORD": self.pw, "REDIS_DB": str(self.db)}
        return e

    def setup(self, s):
        s.http.headers["Authorization"] = "Basic " + base64.b64encode(f"root1:{s.admin}".encode()).decode()
        s.http.headers["OCS-APIRequest"] = "true"

    def main(self, s):
        assert s.http("GET", "/status.php").json["installed"]
        s.http("GET", "/index.php/login", headers={"Authorization": ""}).find("(<html)")
        self.write(s, "hello.txt")
        s.http("PROPFIND", "/remote.php/dav/files/root1/", ok=(207,)).find("(hello.txt)")

    def write(self, s, mark):
        s.http("PUT", f"/remote.php/dav/files/root1/{mark}", raw=mark.encode(), timeout=20)

    def has(self, s, mark):
        a = s.http("GET", f"/remote.php/dav/files/root1/{mark}", ok=None)
        return a.status == 200 and a.body == mark.encode()
