"""BookStack: книги через формы."""
from _php import PhpApp


class Recipe(PhpApp):
    versions = ("26.12", "26.12.1")
    root = "public"
    links = {"storage": "/data/bookstack/storage", "public/uploads": "/data/bookstack/public"}

    def build(self, b):
        b.unpack(f"https://github.com/BookStackApp/BookStack/archive/refs/tags/v{b.v}.tar.gz", strip=1)
        self.composer(b, "composer install --no-dev --no-scripts --no-interaction --no-progress --optimize-autoloader --ignore-platform-reqs && APP_KEY=base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= php artisan package:discover")
        b.sh("rm -rf $OUT/{tests,dev,.github,.forgejo,node_modules}; mkdir -p $OUT/_stand; cp /srv/repo/userland/php/install.php /srv/repo/userland/php/bookstack/env.php $OUT/_stand/; cp /srv/repo/userland/php/bookstack/setup.php $OUT/_stand/bookstack.php")
        self.finish(b, "require __DIR__ . '/bookstack.php';\n")
        p = b.out / "_stand/router.php"
        p.write_text(p.read_text().replace("<?php\n", "<?php\nrequire __DIR__ . '/env.php';\n", 1))

    def env(self, v):
        e = super().env(v)
        return e | {"DB_DATABASE": self.name, "DB_USERNAME": self.name, "APP_URL": e["SITE_URL"], "BOOKSTACK_ADMIN_MAIL": "r@apps.test", "BOOKSTACK_ADMIN_PASSWORD": e["ADMIN_PASSWORD"]}

    def token(self, s, path):
        return s.http("GET", path).find(r'name="_token" value="([^"]*)"')

    def setup(self, s):
        s.http.jar.clear()
        s.http("POST", "/login", form={"_token": self.token(s, "/login"), "email": "r@apps.test", "password": s.admin})
        s.token = self.token(s, "/create-book")

    def main(self, s):
        self.write(s, "Hello book")
        s.http("GET", "/books").find("(Hello book)")

    def write(self, s, mark):
        s.http("POST", "/books", form={"_token": s.token, "name": mark, "description_html": "<p>x</p>"}, timeout=15).find(f"({mark})")

    def has(self, s, mark):
        return s.http("GET", f"/search?term={mark}").text.count(mark) > 3
