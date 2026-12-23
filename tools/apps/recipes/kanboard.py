"""Kanboard: задачи через JSON-RPC."""
import base64
from _php import PhpApp

CONFIG = r'''<?php
define('DATA_DIR', '/data/kanboard'); define('CACHE_DIR', '/data/kanboard/cache'); define('FILES_DIR', '/data/kanboard/files'); define('PLUGINS_DIR', '/data/kanboard/plugins');
define('LOG_DRIVER', 'stderr'); define('MAIL_CONFIGURATION', false); define('PLUGIN_INSTALLER', false); define('API_AUTHENTICATION_TOKEN', getenv('DB_PASSWORD'));
define('KANBOARD_URL', getenv('SITE_URL') . '/');
if (getenv('DB_HOST') !== '127.0.0.1') {
    define('DB_DRIVER', 'postgres'); define('DB_USERNAME', getenv('DB_USER')); define('DB_PASSWORD', getenv('DB_PASSWORD')); define('DB_HOSTNAME', getenv('DB_HOST')); define('DB_NAME', getenv('DB_NAME')); define('DB_PORT', '5432');
} else { define('DB_DRIVER', 'sqlite'); }
'''


class Recipe(PhpApp):
    versions = ("1.2.59", "1.2.60")
    services = ("pg",)
    dirs = ("/data/kanboard/cache", "/data/kanboard/files", "/data/kanboard/plugins")
    deny = "#^/(app|data|libs|vendor|cli|config)#"

    def build(self, b):
        b.unpack(f"https://github.com/kanboard/kanboard/archive/refs/tags/v{b.v}.tar.gz", strip=1)
        (b.out / "config.php").write_text(CONFIG)
        self.finish(b, "chdir(dirname(__DIR__)); $argv = $_SERVER['argv'] = ['cli', 'db:migrate']; $_SERVER['argc'] = $argc = 2; require dirname(__DIR__) . '/cli';\n")

    def rpc(self, s, method, **params):
        a = s.http("POST", "/jsonrpc.php", {"jsonrpc": "2.0", "method": method, "id": 1, "params": params}, timeout=15).json
        assert not a.get("error") and a["result"] is not False, a
        return a["result"]

    def setup(self, s):
        s.http.headers["Authorization"] = "Basic " + base64.b64encode(f"jsonrpc:{self.pw}".encode()).decode()
        if "project" not in s.memo:
            s.memo["project"] = self.rpc(s, "createProject", name="Stand")

    def main(self, s):
        s.http("GET", "/?controller=AuthController&action=login").find("(<html)")
        self.write(s, "hello")

    def write(self, s, mark):
        self.rpc(s, "createTask", title=mark, project_id=s.memo["project"])

    def has(self, s, mark):
        # Поиск — по части названия: n1 находит и n10.
        return [t["title"] for t in self.rpc(s, "searchTasks", project_id=s.memo["project"], query=f"title:{mark}")].count(mark) == 1
