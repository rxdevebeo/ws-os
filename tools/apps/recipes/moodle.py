"""Moodle: разделы курсов через веб-службу REST; cron — заданием."""
from _php import PhpApp

CONFIG = r'''<?php
unset($CFG); global $CFG; $CFG = new stdClass();
// Экземпляры слушают разные порты, а Moodle сверяет порт с адресом сайта и перенаправляет, теряя форму.
if (isset($_SERVER['SERVER_PORT'])) $_SERVER['SERVER_PORT'] = (string) (parse_url(getenv('SITE_URL'), PHP_URL_PORT) ?: 80);
$CFG->dbtype = 'mariadb'; $CFG->dblibrary = 'native'; $CFG->dbhost = getenv('DB_HOST'); $CFG->dbname = getenv('DB_NAME'); $CFG->dbuser = getenv('DB_USER'); $CFG->dbpass = getenv('DB_PASSWORD'); $CFG->prefix = 'mdl_';
$CFG->dboptions = ['dbpersist' => 0, 'dbport' => getenv('DB_PORT'), 'dbsocket' => '', 'dbcollation' => 'utf8mb4_unicode_ci'];
$CFG->wwwroot = getenv('SITE_URL'); $CFG->dataroot = '/data/moodle'; $CFG->localcachedir = '/data/localcache'; $CFG->admin = 'admin'; $CFG->directorypermissions = 0777;
$CFG->disableupdateautodeploy = true; $CFG->disableupdatenotifications = true;
require_once __DIR__ . '/public/lib/setup.php';
'''


class Recipe(PhpApp):
    versions = ("5.3.1", "5.3.2")
    root = "public"
    dirs = ("/data/moodle", "/data/localcache")
    php = ("max_input_vars=5000", "memory_limit=384M")
    memory = 512
    names = 30000

    def build(self, b):
        b.unpack(f"https://github.com/moodle/moodle/archive/refs/tags/v{b.v}.tar.gz", strip=1)
        self.composer(b, "composer config platform.php 8.4.29; composer install --no-dev --no-interaction --no-progress --classmap-authoritative --ignore-platform-reqs")
        # Порт сайта — из адреса, а не из экземпляра (CONFIG в отпечаток сборки не входит).
        (b.out / "config.php").write_text(CONFIG)
        self.finish(b, r'''
$root = dirname(__DIR__);
chdir($root);
$e = fn($n) => getenv($n);
$my = new mysqli($e('DB_HOST'), $e('DB_USER'), $e('DB_PASSWORD'), $e('DB_NAME'), (int) $e('DB_PORT'));
if (getenv('STEP') !== '2') {
    $done = $my->query("SHOW TABLES LIKE 'mdl_user'")->num_rows > 0;
    $argv = $_SERVER['argv'] = $done ? ['upgrade.php', '--non-interactive', '--allow-unstable'] : ['install_database.php', '--agree-license', '--adminuser=root1', '--adminpass=' . $e('ADMIN_PASSWORD'), '--adminemail=r@example.com', '--fullname=Stand', '--shortname=stand'];
    $_SERVER['argc'] = $argc = count($argv);
    chdir($root . '/admin/cli') ;
    require $root . '/admin/cli/' . $argv[0];
    exit;
}
define('CLI_SCRIPT', true);
require $root . '/config.php';
set_config('enablewebservices', 1); set_config('webserviceprotocols', 'rest'); set_config('rememberusername', 0);
$token = md5($e('DB_PASSWORD'));
if (!$DB->record_exists('external_tokens', ['token' => $token])) {
    $u = $DB->get_record('user', ['username' => 'root1']);
    $id = $DB->insert_record('external_services', (object) ['name' => 'stand', 'shortname' => 'stand', 'enabled' => 1, 'restrictedusers' => 0, 'timecreated' => time(), 'downloadfiles' => 0, 'uploadfiles' => 0]);
    foreach (['core_course_create_categories', 'core_course_get_categories'] as $f) { $DB->insert_record('external_services_functions', (object) ['externalserviceid' => $id, 'functionname' => $f]); }
    $DB->insert_record('external_tokens', (object) ['token' => $token, 'privatetoken' => null, 'tokentype' => 0, 'userid' => $u->id, 'externalserviceid' => $id, 'contextid' => context_system::instance()->id, 'creatorid' => $u->id, 'timecreated' => time(), 'name' => 'stand']);
}
purge_all_caches();
echo "moodle: готово\n";
''')

    def programs(self, v):
        p = super().programs(v)
        return {"setup": p["setup"], "setup2": dict(p["setup"], env=p["setup"]["env"] | {"STEP": "2"}), "": p[""]}

    def rpc(self, s, function, **form):
        import hashlib
        a = s.http("POST", "/webservice/rest/server.php", form={"wstoken": hashlib.md5(self.pw.encode()).hexdigest(), "wsfunction": function, "moodlewsrestformat": "json", **form}, timeout=30).json
        assert not (isinstance(a, dict) and a.get("exception")), a
        return a

    def main(self, s):
        s.http("GET", "/login/index.php").find("(logintoken)")
        self.write(s, "hello")

    def write(self, s, mark):
        self.rpc(s, "core_course_create_categories", **{"categories[0][name]": mark, "categories[0][parent]": 0})

    def has(self, s, mark):
        return len(self.rpc(s, "core_course_get_categories", **{"criteria[0][key]": "name", "criteria[0][value]": mark})) == 1
