"""LimeSurvey: опросы через JSON-RPC."""
from _php import PhpApp

CONFIG = r'''<?php
return ['components' => ['db' => ['connectionString' => 'mysql:host=' . getenv('DB_HOST') . ';port=' . getenv('DB_PORT') . ';dbname=' . getenv('DB_NAME') . ';', 'emulatePrepare' => true, 'username' => getenv('DB_USER'), 'password' => getenv('DB_PASSWORD'), 'charset' => 'utf8mb4', 'tablePrefix' => 'lime_'],
        'session' => ['sessionName' => 'LS-STAND'], 'urlManager' => ['urlFormat' => 'get', 'rules' => [], 'showScriptName' => true]],
    'config' => ['debug' => 0, 'debugsql' => 0, 'RPCInterface' => 'json', 'ssl_disable_alert' => true, 'updatable' => false, 'mysqlEngine' => 'InnoDB']];
'''


class Recipe(PhpApp):
    versions = ("7.15.0+261215", "7.15.1+261217")
    links = {"tmp": "/data/lime-tmp", "upload": "/data/upload", "application/config/security.php": "/data/security.php"}
    dirs = ("/data/lime-tmp/assets", "/data/lime-tmp/runtime", "/data/lime-tmp/upload", "/data/upload")
    deny = "#^/(application|vendor|docs|tests)/|^/upload/surveys/.*/fu_#"
    writable = True
    memory = 384
    names = 20000

    def build(self, b):
        b.unpack(f"https://github.com/LimeSurvey/LimeSurvey/archive/refs/tags/{b.v}.tar.gz", strip=1)
        (b.out / "application/config/config.php").write_text(CONFIG)
        b.sh("mkdir -p $OUT/_stand; mv $OUT/upload $OUT/_stand/upload")
        self.finish(b, r'''
$root = dirname(__DIR__);
$e = fn($n) => getenv($n);
wsos_copy(__DIR__ . '/upload', '/data/upload');
$my = new mysqli($e('DB_HOST'), $e('DB_USER'), $e('DB_PASSWORD'), $e('DB_NAME'), (int) $e('DB_PORT'));
$done = $my->query("SHOW TABLES LIKE 'lime_users'")->num_rows > 0;
$argv = $_SERVER['argv'] = $done ? ['console.php', 'updatedb'] : ['console.php', 'install', 'root1', $e('ADMIN_PASSWORD'), 'Root', 'r@example.com'];
$_SERVER['argc'] = $argc = count($argv);
chdir($root . '/application/commands');
require $root . '/application/commands/console.php';
''')

    def rpc(self, s, method, *params):
        a = s.http("POST", "/index.php?r=admin/remotecontrol", {"method": method, "params": params, "id": 1}, timeout=30).json
        assert a.get("error") is None and not (isinstance(a["result"], dict) and a["result"].get("status")), a
        return a["result"]

    def setup(self, s):
        s.key = self.rpc(s, "get_session_key", "root1", s.admin)

    def main(self, s):
        self.write(s, "hello")
        s.http("GET", "/index.php?r=admin/authentication/sa/login").find("(<html)")

    def write(self, s, mark):
        assert isinstance(self.rpc(s, "add_survey", s.key, 0, mark, "en", "G"), int)

    def has(self, s, mark):
        return any(x["surveyls_title"] == mark for x in self.rpc(s, "list_surveys", s.key))
