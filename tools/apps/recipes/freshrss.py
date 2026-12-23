"""FreshRSS: подписки через API."""
from _php import PhpApp


class Recipe(PhpApp):
    versions = ("1.30.4", "1.31.0")
    services = ("pg",)
    root = "p"
    stored = ("/data/rss/config.php",)
    links = {"data": "/data/rss"}
    dirs = ("/data/rss",)

    def build(self, b):
        b.unpack(f"https://github.com/FreshRSS/FreshRSS/archive/refs/tags/{b.v}.tar.gz", strip=1)
        b.sh("mkdir -p $OUT/_stand; mv $OUT/data $OUT/_stand/data; sed -i 's/transformer(getopt(/transformer(stand_getopt(/I' $OUT/cli/CliOptionsParser.php; grep -q stand_getopt $OUT/cli/CliOptionsParser.php")
        self.finish(b, r'''
$root = dirname(__DIR__);
wsos_copy(__DIR__ . '/data', '/data/rss');
chdir($root);
$e = fn($n) => getenv($n);
if (is_file('/data/rss/config.php') && is_file('/data/rss/users/root1/config.php')) { echo "готово\n"; exit; }
$pg = $e('DB_HOST') !== '127.0.0.1';
$first = !is_file('/data/rss/config.php');
$o = $first ? ['default-user' => 'root1', 'auth-type' => 'form', 'base-url' => $e('SITE_URL'), 'language' => 'en', 'title' => 'Stand', 'api-enabled' => 'true', 'disable-update' => 'true']
    + ($pg ? ['db-type' => 'pgsql', 'db-host' => $e('DB_HOST') . ':5432', 'db-user' => $e('DB_USER'), 'db-password' => $e('DB_PASSWORD'), 'db-base' => $e('DB_NAME'), 'db-prefix' => 'f_'] : ['db-type' => 'sqlite'])
  : ['user' => 'root1', 'password' => $e('ADMIN_PASSWORD'), 'api-password' => $e('ADMIN_PASSWORD')];
$argv = $_SERVER['argv'] = [$first ? 'do-install.php' : 'create-user.php'];
// getopt() видит только настоящую командную строку, а пароли в неё не пишут.
function stand_getopt() { return $GLOBALS['o']; }
$_SERVER['argc'] = $argc = count($argv);
require $root . '/cli/' . $argv[0];
''')

    def programs(self, v):
        # Два шага установки — два процесса: каждый сценарий FreshRSS завершает работу сам.
        p = super().programs(v)
        return {"setup0": dict(p["setup"]), **p}

    def setup(self, s):
        s.http.headers.pop("Authorization", None)
        s.http.headers["Authorization"] = "GoogleLogin auth=" + s.http("POST", "/api/greader.php/accounts/ClientLogin", form={"Email": "root1", "Passwd": s.admin}).find(r"Auth=(\S+)")

    def main(self, s):
        s.http("GET", "/i/", headers={"Authorization": ""}).find("(<html)")
        self.write(s, "hello")

    def write(self, s, mark):
        opml = f'<?xml version="1.0"?><opml version="2.0"><head><title>s</title></head><body><outline text="{mark}"><outline text="{mark}" type="rss" xmlUrl="http://stand.example.com/{mark}.xml"/></outline></body></opml>'
        s.http("POST", "/api/greader.php/reader/api/0/subscription/import", raw=opml.encode(), headers={"Content-Type": "text/xml"}, timeout=15)

    def has(self, s, mark):
        return mark in s.http("GET", "/api/greader.php/reader/api/0/subscription/list?output=json").text
