"""phpBB: темы на форуме."""
import re, time
from _php import PhpApp


class Recipe(PhpApp):
    versions = ("3.3.19", "3.3.20")
    stored = ("/data/config.php",)
    links = {"config.php": "/data/config.php", "cache": "/data/cache", "store": "/data/store", "files": "/data/files", "images/avatars/upload": "/data/avatars"}
    dirs = ("/data/cache", "/data/store", "/data/files", "/data/avatars")
    deny = "#^/(config|common)\\.php|^/(cache|files|store|includes|phpbb|vendor|config)/|^/(styles|adm/style|ext)/.*\\.html$#"
    writable = True

    def build(self, b):
        b.unpack(f"https://download.phpbb.com/pub/release/3.3/{b.v}/phpBB-{b.v}.tar.bz2", strip=1)
        b.sh("mkdir $OUT/_stand; mv $OUT/install $OUT/_stand/")
        self.finish(b, r'''
$root = dirname(__DIR__);
chdir($root);
// Оба варианта ставятся из одного каталога install, а phpBB в конце его удаляет.
$lock = fopen(__DIR__ . '/lock', 'c');
flock($lock, LOCK_EX) || exit(1);
$done = is_file('/data/config.php') && filesize('/data/config.php') > 10;
wsos_copy(__DIR__ . '/install', $root . '/install');
$e = fn($n) => getenv($n);
$host = parse_url($e('SITE_URL'), PHP_URL_HOST);
$yaml = $done ? "updater:\n    type: db_only\n" : "installer:\n    admin:\n        name: root1\n        password: {$e('ADMIN_PASSWORD')}\n        email: r@apps.test\n    board:\n        lang: en\n        name: Board\n        description: d\n"
    . "    database:\n        dbms: mysqli\n        dbhost: {$e('DB_HOST')}\n        dbport: {$e('DB_PORT')}\n        dbuser: {$e('DB_USER')}\n        dbpasswd: {$e('DB_PASSWORD')}\n        dbname: {$e('DB_NAME')}\n        table_prefix: phpbb_\n"
    . "    email:\n        enabled: false\n    server:\n        cookie_secure: false\n        server_protocol: http://\n        force_server_vars: false\n        server_name: {$host}\n        server_port: 80\n        script_path: /\n    extensions: []\n";
file_put_contents('/tmp/c.yml', $yaml);
$argv = $_SERVER['argv'] = ['phpbbcli.php', $done ? 'update' : 'install', '/tmp/c.yml'];
$_SERVER['argc'] = $argc = 3;
require $root . '/install/phpbbcli.php';
''')

    def form(self, s, path):
        """Скрытые поля формы. phpBB не примет отправку раньше секунды после открытия."""
        a = s.http("GET", path)
        hidden = dict(re.findall(r'<input type="hidden" name="([^"]*)" value="([^"]*)"', a.text))
        time.sleep(1.1)
        return {k: v for k, v in hidden.items() if k in ("creation_time", "form_token", "sid", "topic_cur_post_id", "lastclick")}

    def setup(self, s):
        s.http.jar.clear()
        path = "/ucp.php?mode=login"
        s.http("POST", path, form=self.form(s, path) | {"username": "root1", "password": s.admin, "login": "Login", "autologin": "on"}).find("(mode=logout)")
        s.posting = self.form(s, "/posting.php?mode=post&f=2")

    def main(self, s):
        self.write(s, "hellotopic")
        s.http("GET", "/viewforum.php?f=2").find("(hellotopic)")

    def write(self, s, mark):
        a = s.http("POST", "/posting.php?mode=post&f=2", form=s.posting | {"subject": mark, "message": mark, "post": "Submit"}, timeout=15)
        a.find("(viewtopic.php\\?[^\"]*#p|has been posted|" + mark + ")")

    def has(self, s, mark):
        return f">{mark}</a>" in s.http("GET", f"/search.php?keywords={mark}&terms=all&sf=titleonly&sr=topics").text
