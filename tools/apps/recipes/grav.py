"""Grav: страницы файлами, API панели управления."""
import os
from _php import PhpApp


class Recipe(PhpApp):
    versions = ("2.2.47", "2.2.48")
    services = ()
    variants = ("l",)
    links = {"user": "/data/user", "cache": "/data/cache", "logs": "/data/logs", "images": "/data/images", "assets": "/data/assets", "backup": "/data/backup", "tmp": "/data/tmp"}
    names = 20000             # панель и дополнения лежат в user/, это 3–4 тысячи файлов
    dirs = ("/data/user", "/data/cache", "/data/logs", "/data/images", "/data/assets", "/data/backup")
    deny = "#^/(user|cache|logs|system|vendor|bin|backup)/.*\\.(txt|md|json|yaml|yml|php|twig|sh|bat)$#"

    def build(self, b):
        b.unpack(f"https://github.com/getgrav/grav/releases/download/{b.v}/grav-admin-v{b.v}.zip")
        b.sh("mv $OUT/grav-admin/* $OUT/ && mv $OUT/grav-admin/.??* $OUT/ 2>/dev/null; rm -rf $OUT/grav-admin; mkdir -p $OUT/_stand; mv $OUT/user $OUT/_stand/user")
        self.finish(b, r'''
wsos_copy(__DIR__ . '/user', '/data/user');
is_dir('/data/user/accounts') || mkdir('/data/user/accounts');
file_put_contents('/data/user/accounts/root1.yaml', "email: r@apps.test\nfullname: Root\ntitle: A\nstate: enabled\naccess:\n  admin:\n    login: true\n    super: true\n  api:\n    access: true\n    super: true\n  site:\n    login: true\nhashed_password: '" . password_hash(getenv('ADMIN_PASSWORD'), PASSWORD_BCRYPT) . "'\n");
''')

    def setup(self, s):
        s.http.headers.pop("Authorization", None)
        a = s.http("POST", "/api/v1/auth/token", {"username": "root1", "password": s.admin}, timeout=60).json["data"]
        s.http.headers["Authorization"] = "Bearer " + a["access_token"]

    def main(self, s):
        s.http("GET", "/").find("(<html)")
        s.http("GET", "/admin").find("(<html)")
        mark = "hello" + os.urandom(3).hex()
        self.write(s, mark)
        s.http("GET", "/" + mark).find(f"(text of {mark})")

    def write(self, s, mark):
        s.http("POST", "/api/v1/pages", {"route": "/" + mark, "title": mark, "template": "default", "content": "text of " + mark}, timeout=20)

    def has(self, s, mark):
        return "text of " + mark in s.http("GET", "/" + mark, ok=None).text
