"""Matomo: установка по шагам веб-мастера, учёт посещений."""
import re
from _php import PhpApp


class Recipe(PhpApp):
    versions = ("5.14.4", "6.0.1")
    stored = ("/data/config/config.ini.php",)
    links = {"config": "/data/config", "tmp": "/data/tmp", "matomo.js": "/data/matomo.js", "piwik.js": "/data/piwik.js"}
    dirs = ("/data/config", "/data/tmp")
    deny = "#^/(config|tmp|core|lang|vendor|console)(/|$)#"
    php = ("memory_limit=384M",)
    memory = 512
    # Установка пишет настройки Apache и значок в каталог кода, не спрашивая прав.
    usual = r"sealed: write to /app/matomo/(\w+/\.htaccess|favicon\.ico|robots\.txt) refused"

    def build(self, b):
        b.unpack(f"https://builds.matomo.org/matomo-{b.v}.tar.gz")
        b.sh("mv $OUT/matomo/* $OUT/; rm -rf $OUT/matomo; mkdir $OUT/_stand; mv $OUT/config $OUT/_stand/config; mv $OUT/matomo.js $OUT/piwik.js $OUT/_stand/")
        self.finish(b, r'''
$root = dirname(__DIR__);
foreach (scandir(__DIR__ . '/config') as $n) { if (is_file(__DIR__ . "/config/$n")) { copy(__DIR__ . "/config/$n", "/data/config/$n"); } }
wsos_copy(__DIR__ . '/config', '/data/config');
// Отчёты по запросу браузера Matomo считает запросом к самому себе: у `php -S`
// один работник, он ждал бы себя. Посещения видны и без отчётов.
file_put_contents('/data/config/common.config.ini.php', "; <?php exit; ?>\n[General]\nenable_browser_archiving_triggering = 0\nbrowser_archiving_disabled_enforce = 1\n");
foreach (['matomo.js', 'piwik.js'] as $n) { copy(__DIR__ . "/$n", "/data/$n"); }
if (is_file('/data/config/config.ini.php')) {
    $argv = $_SERVER['argv'] = ['console', 'core:update', '--yes', '--no-interaction'];
    $_SERVER['argc'] = $argc = 3;
    chdir($root);
    require $root . '/console';
}
''')

    def step(self, s, action, **form):
        extra = ""
        return s.http("POST" if form else "GET", f"/index.php?action={action}{extra}", form=form or None, timeout=60)

    def setup(self, s):
        if "Matomo" in s.http("GET", "/index.php", ok=None).text and not s.memo.get("ready"):
            e = self.env(s.v)
            for a in ("welcome", "systemCheck"):
                self.step(s, a)
            self.step(s, "databaseSetup", type="InnoDB", host=f"{e['DB_HOST']}:3306", username=self.name, password=self.pw, dbname=self.name, tables_prefix="m_", adapter="PDO\\MYSQL", schema="Mariadb", submit="Next")
            self.step(s, "tablesCreation&module=Installation")
            self.step(s, "setupSuperUser&module=Installation", login="root1", password=s.admin, password_bis=s.admin, email="r@example.com", submit="Next").find("(siteName|Set up a Website)")
            self.step(s, "firstWebsiteSetup&module=Installation", siteName="Stand", url="http://stand.example.com", timezone="UTC", ecommerce="0", submit="Next")
            self.step(s, "trackingCode&module=Installation&site_idSite=1&site_name=Stand")
            self.step(s, "finished&module=Installation&site_idSite=1&site_name=Stand", do_not_track="1", anonymise_ip="1", submit="Continue")
            s.memo["ready"] = 1
        s.http.jar.clear()
        a = s.http("GET", "/index.php?module=Login")
        s.http("POST", "/index.php?module=Login", form={"form_login": "root1", "form_password": s.admin, "form_nonce": a.find(r'name="form_nonce"[^>]*value="([^"]*)"')}).find("(token_auth)")

    def main(self, s):
        self.write(s, "hello")
        assert self.has(s, "hello")

    def write(self, s, mark):
        a = s.http("GET", f"/matomo.php?idsite=1&rec=1&url=http://stand.example.com/{mark}&action_name={mark}&rand={mark}&send_image=1", timeout=15)
        assert a.body[:3] == b"GIF"

    def has(self, s, mark):
        a = s.http("GET", "/index.php?module=Live&action=getLastVisitsDetails&idSite=1&period=day&date=today&filter_limit=500&segment=pageTitle%3D%3D" + mark)
        return mark in a.text
