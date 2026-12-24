"""Dolibarr: контрагенты через веб."""
from _php import PhpApp


class Recipe(PhpApp):
    versions = ("24.0.3", "24.0.4")
    root = "htdocs"
    links = {"htdocs/conf/conf.php": "/data/conf.php"}
    dirs = ("/data/documents", "/data/sessions")
    deny = "#^/(conf|install)/#"
    php = ("memory_limit=256M", "session.save_path=/data/sessions")  # /tmp не переживает перезапуск
    names = 8000

    def build(self, b):
        b.unpack(f"https://github.com/Dolibarr/dolibarr/archive/refs/tags/{b.v}.tar.gz", strip=1)
        self.finish(b, r'''
$x = fn($n) => var_export(getenv($n), true);
file_put_contents('/data/conf.php', "<?php\n\$dolibarr_main_url_root={$x('SITE_URL')};\n\$dolibarr_main_document_root='/app/dolibarr/htdocs';\n\$dolibarr_main_url_root_alt='/custom';\n\$dolibarr_main_document_root_alt='/app/dolibarr/htdocs/custom';\n"
    . "\$dolibarr_main_data_root='/data/documents';\n\$dolibarr_main_db_host={$x('DB_HOST')};\n\$dolibarr_main_db_port='3306';\n\$dolibarr_main_db_name={$x('DB_NAME')};\n\$dolibarr_main_db_prefix='llx_';\n\$dolibarr_main_db_user={$x('DB_USER')};\n\$dolibarr_main_db_pass={$x('DB_PASSWORD')};\n"
    . "\$dolibarr_main_db_type='mysqli';\n\$dolibarr_main_db_character_set='utf8mb4';\n\$dolibarr_main_db_collation='utf8mb4_unicode_ci';\n\$dolibarr_main_authentication='dolibarr';\n\$dolibarr_main_prod='1';\n\$dolibarr_main_force_https='0';\n\$dolibarr_main_restrict_os_commands='';\n\$dolibarr_nocsrfcheck='0';\n\$dolibarr_main_instance_unique_id=" . var_export(md5(getenv('DB_PASSWORD')), true) . ";\n");
''')
        # Шаги установщика Dolibarr — отдельные сценарии: таблицы, управляющий, а у
        # новой версии — обновление базы. В /data/done — версия, до которой он дошёл.
        (b.out / "_stand/step.php").write_text(r'''<?php
$to = getenv('VERSION');
$n = $argv[1];
$from = is_file('/data/done') ? trim(file_get_contents('/data/done')) : '';
$steps = $from === '' ? [
    'tables' => ['step2.php', 'set'],
    'admin' => ['step5.php', '', '', 'en_US', 'set', 'root1', getenv('ADMIN_PASSWORD'), getenv('ADMIN_PASSWORD'), '444'],
] : [
    'schema' => ['upgrade.php', $from, $to],
    'data' => ['upgrade2.php', $from, $to],
    'finish' => ['step5.php', $from, $to, 'en_US', 'upgrade'],
];
if ($from === $to || !isset($steps[$n])) { exit(0); }
if ($from !== '') { touch('/data/documents/upgrade.unlock'); }
chdir('/app/dolibarr/htdocs/install');
$argv = $_SERVER['argv'] = $steps[$n];
$_SERVER['argc'] = $argc = count($argv);
$_SERVER['PHP_SELF'] = $_SERVER['SCRIPT_NAME'] = "/install/$argv[0]";
register_shutdown_function(function () use ($n, $to) {
    $s = trim(preg_replace('/\s+/', ' ', strip_tags(ob_get_clean())));
    echo "$n: ", substr($s, -600), "\n";
    if ($n === 'admin' || $n === 'finish') { file_put_contents('/data/done', $to); @unlink('/data/documents/upgrade.unlock'); }
});
ob_start();
require $argv[0];
''')

    def programs(self, v):
        p = super().programs(v)
        step = lambda n: p["setup"] | {"command": [*p["setup"]["command"][:-1], f"/app/{self.name}/_stand/step.php", n], "env": p["setup"]["env"] | {"VERSION": self.version}}
        return {"setup": p["setup"], **{n: step(n) for n in ("tables", "admin", "schema", "data", "finish")}, "": p[""]}

    def setup(self, s):
        s.http.jar.clear()
        a = s.http("GET", "/index.php")
        s.http("POST", "/index.php?mainmenu=home", form={"token": a.find(r'name="token" value="([^"]*)"'), "actionlogin": "login", "loginfunction": "loginfunction", "username": "root1", "password": s.admin}, timeout=60)
        if not s.memo.get("module"):
            a = s.http("GET", "/admin/modules.php")
            s.http("GET", "/admin/modules.php?id=1&action=set&value=modSociete&token=" + a.find(r'name="anti-csrf-newtoken" content="([^"]*)"'), timeout=60)
            s.memo["module"] = 1

    def main(self, s):
        self.write(s, "hello")
        s.http("GET", "/societe/list.php").find("(hello)")

    def write(self, s, mark):
        a = s.http("GET", "/societe/card.php?action=create", timeout=15)
        assert 'name="actionlogin"' not in a.text, "вход забыт"
        s.http("POST", "/societe/card.php", form={"token": a.find(r'name="token" value="([^"]*)"'), "action": "add", "name": mark, "client": "1", "fournisseur": "0", "status": "1", "customer_code": "", "code_client": "", "private": "0"}, timeout=15)

    def has(self, s, mark):
        return f">{mark}<" in s.http("GET", f"/societe/list.php?search_nom={mark}").text
