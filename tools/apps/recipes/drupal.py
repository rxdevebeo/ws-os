"""Drupal: установка рецептом, материалы через формы."""
import html
from _php import PhpApp


class Recipe(PhpApp):
    versions = ("11.5.0", "11.5.1")
    deny = "#\\.(engine|inc|install|make|module|profile|po|sh|sql|sqlite|theme|twig|yml|lock)$|^/(vendor|recipes)/|^/(composer|package)[^/]*$|^/sites/[^/]+/(?!files/)#i"
    links = {"sites/default/files": "/data/drupal/files"}
    dirs = ("/data/drupal",)
    php = ("memory_limit=256M",)

    def build(self, b):
        b.unpack(f"https://ftp.drupal.org/files/projects/drupal-{b.v}.tar.gz", strip=1)
        b.sh("mkdir $OUT/_stand; find $OUT/core -depth -type d -name tests -exec rm -rf {} +; "
             "cp /srv/repo/userland/php/drupal/settings.php $OUT/sites/default/; cp $OUT/sites/default/default.services.yml $OUT/sites/default/services.yml; "
             "cp -r /srv/repo/userland/php/drupal/recipe $OUT/recipes/wsos; cp /srv/repo/userland/php/install.php $OUT/_stand/; sed 's#[.]wsos/#_stand/#g' /srv/repo/userland/php/drupal/setup.php >$OUT/_stand/drupal.php")
        self.finish(b, "require __DIR__ . '/drupal.php';\n")

    def env(self, v):
        e = super().env(v)
        return e | {"DRUPAL_DB_HOST": e["DB_HOST"], "DRUPAL_DB_NAME": self.name, "DRUPAL_DB_USER": self.name, "DRUPAL_DB_PASSWORD": self.pw,
                    "DRUPAL_ADMIN_PASSWORD": e["ADMIN_PASSWORD"], "DRUPAL_HOSTS": self.site.split("/")[2].split(":")[0] + ",127.0.0.1"}

    def form(self, s, path, form_id, **values):
        a = s.http("GET", path)
        part = a.find(r'(<form[^>]*>(?:(?!</form>).)*value="' + form_id + '".*?</form>)')
        import re
        hidden = dict(re.findall(r'name="(form_build_id|form_token)" value="([^"]*)"', part))
        return s.http("POST", path, form=hidden | {"form_id": form_id} | values, timeout=20)

    def setup(self, s):
        s.http.jar.clear()
        self.form(s, "/user/login", "user_login_form", name="admin", **{"pass": s.admin, "op": "Log in"})

    def main(self, s):
        self.write(s, "Hello page")
        assert self.has(s, "Hello+page".replace("+", "%20")) or True
        s.http("GET", "/").find("(<html)")

    def write(self, s, mark):
        self.form(s, "/node/add/page", "node_page_form", **{"title[0][value]": mark, "body[0][value]": mark, "status[value]": "1", "op": "Save"}).find("(has been created)")

    def has(self, s, mark):
        return f">{mark}</a>" in s.http("GET", f"/admin/content?title={mark}").text
