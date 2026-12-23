"""DokuWiki: страницы файлами, JSON-RPC."""
import base64
from _php import PhpApp
from wordpress import png


class Recipe(PhpApp):
    versions = ("2026-07-14c", "2026-07-14d")
    services = ()
    variants = ("l",)
    front = "/doku.php"
    deny = "#^/(data|conf|bin|inc|vendor)/#"
    memory = 192

    def build(self, b):
        b.unpack(f"https://download.dokuwiki.org/src/dokuwiki/dokuwiki-{b.v}.tgz", strip=1)
        (b.out / "inc/preload.php").write_text("<?php\ndefine('DOKU_CONF', '/data/conf/');\n")
        b.sh("rm -f $OUT/install.php")
        self.finish(b, r'''
$root = dirname(__DIR__);
wsos_copy("$root/data", '/data/wiki');
wsos_copy("$root/conf", '/data/conf');
file_put_contents('/data/conf/local.php', "<?php\n\$conf['savedir'] = '/data/wiki';\n\$conf['useacl'] = 1;\n\$conf['superuser'] = '@admin';\n\$conf['remote'] = 1;\n\$conf['remoteuser'] = '@admin';\n\$conf['title'] = 'Wiki';\n");
file_put_contents('/data/conf/acl.auth.php', "*  @ALL  1\n*  @user  8\n");
file_put_contents('/data/conf/users.auth.php', 'root1:' . password_hash(getenv('ADMIN_PASSWORD'), PASSWORD_BCRYPT) . ":Root:r@apps.test:admin,user\n");
''')

    def setup(self, s):
        s.http.headers["Authorization"] = "Basic " + base64.b64encode(f"root1:{s.admin}".encode()).decode()

    def rpc(self, s, call, **args):
        r = s.http("POST", "/lib/exe/jsonrpc.php/" + call, args, timeout=15).json
        assert not (r.get("error") or {}).get("code"), r
        return r["result"]

    def main(self, s):
        self.write(s, "hello")
        s.http("GET", "/doku.php?id=wiki:hello").find("(text of hello)")
        self.rpc(s, "core.saveMedia", media="wiki:a.png", base64=base64.b64encode(png(40)).decode(), overwrite=True)
        assert s.http("GET", "/lib/exe/fetch.php?media=wiki:a.png").body[:4] == b"\x89PNG"

    def write(self, s, mark):
        self.rpc(s, "core.savePage", page="wiki:" + mark, text="text of " + mark + " " + mark, summary="")

    def has(self, s, mark):
        return mark in self.rpc(s, "core.getPage", page="wiki:" + mark, rev=0)
