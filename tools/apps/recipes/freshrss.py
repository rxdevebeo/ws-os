"""FreshRSS: категории лент через веб."""
from _php import PhpApp


class Recipe(PhpApp):
    versions = ("1.30.4", "1.31.0")
    services = ("pg",)
    root = "p"
    links = {"data": "/data/rss"}
    dirs = ("/data/rss",)

    def build(self, b):
        b.unpack(f"https://github.com/FreshRSS/FreshRSS/archive/refs/tags/{b.v}.tar.gz", strip=1)
        b.sh("mkdir -p $OUT/_stand; mv $OUT/data $OUT/_stand/data")
        self.finish(b, r'''
$root = dirname(__DIR__);
wsos_copy(__DIR__ . '/data', '/data/rss');
chdir($root);
$e = fn($n) => getenv($n);
if (is_file('/data/rss/config.php') && is_file('/data/rss/users/root1/config.php')) { echo "готово\n"; exit; }
$pg = $e('DB_HOST') !== '127.0.0.1';
$first = !is_file('/data/rss/config.php');
$argv = $_SERVER['argv'] = $first ? array_merge(['do-install.php', '--default-user', 'root1', '--auth-type', 'form', '--base-url', $e('SITE_URL'), '--language', 'en', '--title', 'Stand', '--disable-update'],
    $pg ? ['--db-type', 'pgsql', '--db-host', $e('DB_HOST') . ':5432', '--db-user', $e('DB_USER'), '--db-password', $e('DB_PASSWORD'), '--db-base', $e('DB_NAME'), '--db-prefix', 'f_'] : ['--db-type', 'sqlite'])
  : ['create-user.php', '--user', 'root1', '--password', $e('ADMIN_PASSWORD'), '--no-default-feeds'];
$_SERVER['argc'] = $argc = count($argv);
require $root . '/cli/' . $argv[0];
''')

    def programs(self, v):
        # Два шага установки — два процесса: каждый сценарий FreshRSS завершает работу сам.
        p = super().programs(v)
        return {"setup0": dict(p["setup"]), **p}

    def token(self, a):
        return a.find(r'name="_csrf" value="([^"]*)"')

    def setup(self, s):
        s.http.jar.clear()
        # Вход — вызовом с хешем в браузере; API с паролем проще.
        a = s.http("GET", "/i/?c=auth&a=formLogin&u=root1&p=" + s.admin + "&unsafe=1", ok=None)
        import re
        j = s.http("GET", "/i/?c=javascript&a=nonce&user=root1").json
        s.nonce = j
        hashed = self.hash(j["salt1"], j["nonce"], s.admin)
        s.http("POST", "/i/?c=auth&a=login", form={"_csrf": self.token(s.http("GET", "/i/?c=auth&a=login")), "username": "root1", "challenge": hashed})
        s.token = self.token(s.http("GET", "/i/?c=subscription&a=add"))

    def hash(self, salt, nonce, password):
        import crypt_
        return crypt_.bcrypt(crypt_.bcrypt(password, salt) and nonce + crypt_.bcrypt(password, salt), crypt_.salt(4))

    def main(self, s):
        self.write(s, "hello")

    def write(self, s, mark):
        s.http("POST", "/i/?c=category&a=create", form={"_csrf": s.token, "new-category": mark}, timeout=15)

    def has(self, s, mark):
        return mark in s.http("GET", "/i/?c=subscription").text
