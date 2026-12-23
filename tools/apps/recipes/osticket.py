"""osTicket: заявки через API."""
from _php import PhpApp


class Recipe(PhpApp):
    versions = ("1.18.4", "1.18.5")
    stored = ("/data/ost-config.php",)
    links = {"include/ost-config.php": "/data/ost-config.php"}
    deny = "#^/include/#"
    php = ("error_reporting=6135",)
    dns = True  # проверяет почтовый домен заявителя

    def build(self, b):
        b.unpack(f"https://github.com/osTicket/osTicket/releases/download/v{b.v}/osTicket-v{b.v}.zip", to="z")
        b.sh("cp -r z/upload/. $OUT/; mkdir -p $OUT/_stand; cp $OUT/include/ost-sampleconfig.php $OUT/_stand/")
        self.finish(b, r'''
$c = '/data/ost-config.php';
is_file($c) || copy(__DIR__ . '/ost-sampleconfig.php', $c);
$e = fn($n) => getenv($n);
mysqli_report(MYSQLI_REPORT_OFF);
$m = new mysqli($e('DB_HOST'), $e('DB_USER'), $e('DB_PASSWORD'), $e('DB_NAME'), (int) $e('DB_PORT'));
if ($m->query("SELECT 1 FROM ost_api_key LIMIT 1")) {
    $m->query("INSERT IGNORE INTO ost_api_key (isactive, ipaddr, apikey, can_create_tickets, can_exec_cron, notes, updated, created) VALUES (1, '127.0.0.1', '" . strtoupper(md5($e('DB_PASSWORD'))) . "', 1, 1, 'stand', now(), now())");
}
''')

    def setup(self, s):
        import hashlib
        e = self.env(s.v)
        if not s.memo.get("ready"):
            s.http("GET", "/setup/install.php")
            s.http("POST", "/setup/install.php", form={"s": "prereq"})
            a = s.http("POST", "/setup/install.php", form={"s": "install", "helpdesk_url": s.http.base + "/", "name": "Stand", "email": "help@example.com", "lang_id": "en_US", "fname": "Root", "lname": "One", "admin_email": "r@example.com", "username": "rootone", "passwd": s.admin, "passwd2": s.admin,
                                                            "prefix": "ost_", "dbhost": e["DB_HOST"] + ":3306", "dbname": self.name, "dbuser": self.name, "dbpass": self.pw, "timezone": "UTC"}, timeout=120)
            import re
            assert "Congratulations" in a.text, re.findall(r'class="error">\s*(?:<strong>)?([^<]+)', a.text)
            s.memo["ready"] = 1
        s.http.headers["X-API-Key"] = hashlib.md5(self.pw.encode()).hexdigest().upper()
        s.http.jar.clear()
        t = s.http("GET", "/scp/login.php").find(r'name="__CSRFToken__" value="([^"]*)"')
        s.http("POST", "/scp/login.php", form={"__CSRFToken__": t, "do": "scplogin", "userid": "rootone", "passwd": s.admin, "ajax": "0"})

    def main(self, s):
        self.write(s, "hello")
        s.http("GET", "/").find("(<html)")

    def write(self, s, mark):
        a = s.http("GET", "/open.php")
        t = a.find(r'name="__CSRFToken__" value="([^"]*)"')
        form = s.http("GET", "/ajax.php/form/help-topic/2", headers={"Referer": s.http.base + "/open.php"}).json["html"]
        import re
        names = re.findall(r'(?:name|id)="([0-9a-f]{12,16})"', form)
        user = re.findall(r'type="(?:text|email|tel)"[^>]*?(?:name|id)="_?([0-9a-f]{12,16})"', a.text)
        s.http("POST", "/open.php", form={"__CSRFToken__": t, "a": "open", "topicId": "2", user[0]: mark + "@example.com", user[1]: mark, names[0]: mark, names[-1] if len(names) > 1 else "message": mark, "message": mark}, timeout=20)

    def has(self, s, mark):
        return mark in s.http("GET", f"/scp/tickets.php?a=search&query={mark}").text
