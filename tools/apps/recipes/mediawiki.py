"""MediaWiki: правки через API."""
import urllib.parse
from _php import PhpApp


class Recipe(PhpApp):
    versions = ("1.46.5", "1.47.1")
    stored = ("/data/LocalSettings.php",)
    links = {"LocalSettings.php": "/data/LocalSettings.php", "images": "/data/images", "cache": "/data/cache"}
    dirs = ("/data/images", "/data/cache")
    deny = "#^/(maintenance|includes|languages|vendor|tests|cache|sql|LocalSettings)#"
    memory = 384

    def build(self, b):
        b.unpack(f"https://releases.wikimedia.org/mediawiki/{b.v.rsplit('.', 1)[0]}/mediawiki-{b.v}.tar.gz", strip=1)
        self.finish(b, r'''
$root = dirname(__DIR__);
chdir($root);
$e = fn($n) => getenv($n);
$ls = '/data/LocalSettings.php';
if (!is_file($ls)) {
    file_put_contents('/tmp/pass', $e('ADMIN_PASSWORD')); file_put_contents('/tmp/dbpass', $e('DB_PASSWORD'));
    $argv = ['run.php', 'install', '--confpath', '/data', '--dbtype', 'mysql', '--dbserver', $e('DB_HOST') . ':' . $e('DB_PORT'), '--dbname', $e('DB_NAME'), '--dbuser', $e('DB_USER'), '--dbpassfile', '/tmp/dbpass',
        '--server', $e('SITE_URL'), '--scriptpath', '', '--passfile', '/tmp/pass', '--extensions=ParserFunctions,Cite', '--skins', 'Vector', 'Stand', 'Root1'];
    register_shutdown_function(function () use ($ls) { is_file($ls) && file_put_contents($ls, "\n\$wgMainCacheType = CACHE_ACCEL; \$wgSessionCacheType = CACHE_DB; \$wgJobRunRate = 1; \$wgUseImageMagick = false; \$wgDiff3 = false; \$wgRateLimits = [];\n", FILE_APPEND); });
} else {
    // update чистит objectcache вместе с сеансами: только при смене версии.
    if (@file_get_contents('/data/version') === __VERSION__) { exit; }
    $argv = ['run.php', 'update', '--quick', '--skip-external-dependencies'];
}
register_shutdown_function(function () use ($ls) { is_file($ls) && (error_get_last()['type'] ?? 0) !== E_ERROR && file_put_contents('/data/version', __VERSION__); });
$_SERVER['argv'] = $argv; $_SERVER['argc'] = $argc = count($argv);
require $root . '/maintenance/run.php';
'''.replace('__VERSION__', repr(b.v)))

    def api(self, s, **form):
        a = s.http("POST", "/api.php", form={"format": "json", **form}, timeout=30).json
        assert "error" not in a, a["error"]
        return a

    def setup(self, s):
        s.http.jar.clear()
        t = self.api(s, action="query", meta="tokens", type="login")["query"]["tokens"]["logintoken"]
        r = self.api(s, action="login", lgname="Root1", lgpassword=s.admin, lgtoken=t)
        assert r["login"]["result"] == "Success", r
        s.token = self.api(s, action="query", meta="tokens")["query"]["tokens"]["csrftoken"]

    def main(self, s):
        self.write(s, "Hello page")
        s.http("GET", "/index.php?title=Hello_page").find("(text of Hello page)")

    def write(self, s, mark):
        assert self.api(s, action="edit", title=mark, text="text of " + mark, token=s.token)["edit"]["result"] == "Success"

    def has(self, s, mark):
        return s.http("GET", "/index.php?action=raw&title=" + urllib.parse.quote(mark), ok=None).text == "text of " + mark
