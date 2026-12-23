"""Joomla: установщик командной строки, статьи в админке."""
import html
from _php import PhpApp


class Recipe(PhpApp):
    versions = ("6.2.1", "6.2.2")
    stored = ("/data/configuration.php",)
    links = {"configuration.php": "/data/configuration.php", "images/up": "/data/images", "tmp": "/data/tmp", "administrator/logs": "/data/logs",
             "cache": "/data/cache", "administrator/cache": "/data/acache"}
    dirs = ("/data/images", "/data/logs", "/data/cache", "/data/acache")
    writable = True

    def build(self, b):
        b.unpack(f"https://github.com/joomla/joomla-cms/releases/download/{b.v}/Joomla_{b.v}-Stable-Full_Package.tar.gz")
        # С каталогом installation сайт отправляет всех в установщик.
        b.sh("mkdir $OUT/_stand; mv $OUT/installation $OUT/_stand/")
        self.finish(b, r'''
$root = dirname(__DIR__);
chdir($root);
// PHP_SAPI у `php -S` — cli-server, и Joomla принимает его за командную строку:
// адреса админки без live_site неверны.
register_shutdown_function(function () {
    $f = '/data/configuration.php';
    if (is_file($f)) { file_put_contents($f, preg_replace("/live_site = '[^']*'/", "live_site = '" . getenv('SITE_URL') . "'", file_get_contents($f))); }
});
if (is_file('/data/configuration.php')) {
    $argv = $_SERVER['argv'] = ['joomla.php', 'maintenance:database', '--fix', '-n'];
    $_SERVER['argc'] = $argc = count($argv);
    require $root . '/cli/joomla.php';
    exit;
}
wsos_copy(__DIR__ . '/installation', $root . '/installation');
$e = fn($n) => getenv($n);
$argv = $_SERVER['argv'] = ['joomla.php', 'install', '-n', '--site-name=Site', '--admin-user=Root', '--admin-username=root1', '--admin-password=' . $e('ADMIN_PASSWORD'),
    '--admin-email=r@apps.test', '--db-type=mysqli', '--db-host=' . $e('DB_HOST') . ':' . $e('DB_PORT'), '--db-user=' . $e('DB_USER'), '--db-pass=' . $e('DB_PASSWORD'),
    '--db-name=' . $e('DB_NAME'), '--db-prefix=j_', '--db-encryption=0', '--public-folder='];
$_SERVER['argc'] = $argc = count($argv);
require $root . '/installation/joomla.php';
''')

    def token(self, a):
        return a.find(r'"csrf\.token":"([0-9a-f]{32})"')

    def setup(self, s):
        s.http.jar.clear()
        a = s.http("GET", "/administrator/index.php")
        s.http("POST", "/administrator/index.php", form={"username": "root1", "passwd": s.admin, "option": "com_login", "task": "login",
                                                         "return": a.find(r'name="return" value="([^"]*)"'), self.token(a): "1"})
        s.token = self.token(s.http("GET", "/administrator/index.php?option=com_content&view=articles"))

    def main(self, s):
        self.write(s, "Hello article")
        s.http("GET", "/").find("(Hello article)")

    def write(self, s, mark):
        a = s.http("POST", "/administrator/index.php?option=com_content&view=article&layout=edit&id=0", form={
            "jform[title]": mark, "jform[alias]": "", "jform[catid]": "2", "jform[articletext]": "<p>x</p>", "jform[state]": "1", "jform[language]": "*", "jform[access]": "1",
            "jform[featured]": "1", "jform[id]": "0", "task": "article.save", s.token: "1"}, timeout=15)
        a.find(r"(Article saved)")

    def has(self, s, mark):
        a = s.http("GET", f"/administrator/index.php?option=com_content&view=articles&filter[search]={mark}")
        a.find(r"(com_content)")
        return f"task=article.edit" in a.text and mark in a.text and "No Matching Results" not in a.text
