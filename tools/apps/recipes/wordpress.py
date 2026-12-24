"""WordPress: запись, картинка с миниатюрами, вход; база — MariaDB."""
import base64, struct, zlib
from group import Failed
from _php import PhpApp

CONFIG = r'''<?php
foreach (['DB_NAME' => 'DB_NAME', 'DB_USER' => 'DB_USER', 'DB_PASSWORD' => 'DB_PASSWORD'] as $k => $v) { define($k, getenv($v)); }
define('DB_HOST', getenv('DB_HOST') . ':' . getenv('DB_PORT'));
define('DB_CHARSET', 'utf8mb4'); define('DB_COLLATE', '');
define('DISALLOW_FILE_MODS', true); define('AUTOMATIC_UPDATER_DISABLED', true); define('DISABLE_WP_CRON', true);
define('WP_HOME', getenv('SITE_URL')); define('WP_SITEURL', getenv('SITE_URL'));
foreach (['AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT'] as $k) {
    define($k, hash('sha256', $k . getenv('DB_PASSWORD')));
}
$table_prefix = 'wp_';
defined('ABSPATH') || define('ABSPATH', __DIR__ . '/');
require_once ABSPATH . 'wp-settings.php';
'''


def png(n):
    row = b"\0" + bytes((x * 7 + 3) % 256 for x in range(3 * n))
    chunk = lambda k, d: struct.pack(">I", len(d)) + k + d + struct.pack(">I", zlib.crc32(k + d))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", n, n, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(row * n)) + chunk(b"IEND", b"")


class Recipe(PhpApp):
    versions = ("7.1.5", "7.2")
    links = {"wp-content/uploads": "/data/uploads"}
    dirs = ("/data/uploads",)
    deny = "#^/(wp-config\\.php|wp-includes/.*\\.php|xmlrpc\\.php)$#"
    plugins = ()

    def build(self, b):
        self.unpack(b)
        self.finish(b, self.install())

    def unpack(self, b):
        b.unpack(f"https://wordpress.org/wordpress-{b.v}.tar.gz", strip=1)
        (b.out / "wp-config.php").write_text(CONFIG)

    def install(self):
        more = "".join(f"$r = activate_plugin('{p}'); if (is_wp_error($r)) {{ fwrite(STDERR, $r->get_error_message()); exit(1); }}\n" for p in self.plugins)
        return r'''
define('WP_INSTALLING', true);
$_SERVER['HTTP_HOST'] = parse_url(getenv('SITE_URL'), PHP_URL_HOST);
require dirname(__DIR__) . '/wp-load.php';
require ABSPATH . 'wp-admin/includes/upgrade.php';
require_once ABSPATH . 'wp-admin/includes/plugin.php';
if (!is_blog_installed()) {
    add_filter('pre_wp_mail', '__return_true');
    wp_install('Site', 'root1', 'r@apps.test', true, '', getenv('ADMIN_PASSWORD'));
}
wp_upgrade();
''' + more + "echo 'installed ' . get_option('db_version') . \"\\n\";\n"

    def setup(self, s):
        s.http.jar.clear()
        s.http.headers.pop("X-WP-Nonce", None)
        s.http("GET", "/wp-login.php")
        s.http("POST", "/wp-login.php", form={"log": "root1", "pwd": s.admin, "testcookie": "1", "redirect_to": "/wp-admin/"})
        nonce = s.http("GET", "/wp-admin/admin-ajax.php?action=rest-nonce").text
        if len(nonce) != 10:
            raise Failed("нет входа: " + nonce[:100])
        s.http.headers["X-WP-Nonce"] = nonce

    def main(self, s):
        m = s.http("POST", "/?rest_route=/wp/v2/media", raw=png(900), headers={"Content-Type": "image/png", "Content-Disposition": "attachment; filename=a.png"}, timeout=60).json
        assert m["media_details"]["sizes"].get("medium"), "нет миниатюр"
        assert s.http("GET", m["source_url"]).body[:4] == b"\x89PNG"
        p = s.http("POST", "/?rest_route=/wp/v2/posts", {"title": "Hello", "content": "<p>text</p>", "status": "publish", "featured_media": m["id"]}).json
        s.http("GET", f"/?p={p['id']}").find("(Hello)")
        # После отката база новее кода: панель просит подтвердить её версию.
        if "upgrade.php" in s.http("GET", "/wp-admin/").url:
            s.http("GET", "/wp-admin/upgrade.php?step=1", timeout=60)
        s.http("GET", "/wp-admin/").find("(wp-admin-bar)")

    def write(self, s, mark):
        s.http("POST", "/?rest_route=/wp/v2/posts", {"title": mark, "content": mark, "status": "publish"}, timeout=15)

    def has(self, s, mark):
        return bool(s.http("GET", f"/?rest_route=/wp/v2/posts&search={mark}").json)
