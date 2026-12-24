"""OpenCart: производители через панель управления."""
import time
from _php import PhpApp


class Recipe(PhpApp):
    versions = ("4.1.0.3", "4.1.0.4")
    stored = ("/data/config.php", "/data/admin-config.php",)
    links = {"config.php": "/data/config.php", "admin/config.php": "/data/admin-config.php", "system/storage": "/data/storage", "image/cache": "/data/image-cache", "image/catalog": "/data/catalog"}
    dirs = ("/data/storage", "/data/image-cache", "/data/catalog")
    deny = "#^/(system|config\\.php)#"
    writable = True

    def build(self, b):
        b.sh("mkdir z")
        b.unpack(f"https://github.com/opencart/opencart/releases/download/{b.v}/opencart-{b.v}.zip", to="z")
        b.sh("d=$(find z -maxdepth 3 -type d -name upload | head -1); cp -r $d/. $OUT/; mkdir -p $OUT/_stand; mv $OUT/install $OUT/_stand/; mv $OUT/system/storage $OUT/_stand/storage; mkdir -p $OUT/image/catalog; mv $OUT/image/catalog $OUT/_stand/catalog; rm -f $OUT/config-dist.php $OUT/admin/config-dist.php")
        self.finish(b, r'''
$root = dirname(__DIR__);
$e = fn($n) => getenv($n);
wsos_copy(__DIR__ . '/storage', '/data/storage'); wsos_copy(__DIR__ . '/catalog', '/data/catalog');
if (is_file('/data/config.php') && filesize('/data/config.php') > 100) { exit; }
touch('/data/config.php'); touch('/data/admin-config.php');
wsos_copy(__DIR__ . '/install', $root . '/install');
$argv = $_SERVER['argv'] = ['cli_install.php', 'install', '--username', 'root1', '--email', 'r@example.com', '--password', substr($e('ADMIN_PASSWORD'), 0, 20), '--http_server', $e('SITE_URL') . '/', '--db_driver', 'mysqli', '--db_hostname', $e('DB_HOST'), '--db_username', $e('DB_USER'), '--db_password', $e('DB_PASSWORD'), '--db_database', $e('DB_NAME'), '--db_port', $e('DB_PORT'), '--db_prefix', 'oc_', '--language', 'en-gb'];
$_SERVER['argc'] = $argc = count($argv);
chdir($root . '/install');
register_shutdown_function(function () { if (filesize('/data/config.php') < 100) { exit(1); } });
require $root . '/install/cli_install.php';
''')

    def setup(self, s):
        s.http.jar.clear()
        t = s.http("GET", "/admin/index.php?route=common/login").find(r"login_token=([0-9a-f]+)")
        a = s.http("POST", f"/admin/index.php?route=common/login.login&login_token={t}", form={"username": "root1", "password": s.admin[:20]}).json
        assert "redirect" in a, a
        s.token = a["redirect"].split("user_token=")[1]

    def main(self, s):
        s.http("GET", "/").find("(<html)")
        self.write(s, f"hello{time.time_ns()}")  # метка не повторяется

    def write(self, s, mark):
        a = s.http("POST", f"/admin/index.php?route=catalog/manufacturer.save&user_token={s.token}", form={"name": mark, "manufacturer_store[]": "0", "sort_order": "0", "manufacturer_id": "0", "image": "", "manufacturer_seo_url[0][1]": mark}, timeout=15).json
        assert a.get("success"), a

    def has(self, s, mark):
        return any(x["name"] == mark for x in s.http("GET", f"/admin/index.php?route=catalog/manufacturer.autocomplete&user_token={s.token}&filter_name={mark}").json)
