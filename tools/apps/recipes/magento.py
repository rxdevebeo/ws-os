"""Magento: открытая сборка Mage-OS — репозиторий Adobe отдаёт пакеты только по ключам."""
from group import base_dir, password, stand
from _php import PhpApp

INSTALL = r'''
$argv = $_SERVER['argv'] = ['bin/magento', 'setup:install', '--no-interaction', '--base-url=' . $e('SITE_URL') . '/', '--db-host=' . $e('DB_HOST'), '--db-name=' . $e('DB_NAME'), '--db-user=' . $e('DB_USER'), '--db-password=' . $e('DB_PASSWORD'),
    '--admin-firstname=R', '--admin-lastname=S', '--admin-email=r@example.com', '--admin-user=root1', '--admin-password=' . $e('ADMIN_PASSWORD') . '1a', '--language=en_US', '--currency=USD', '--timezone=UTC', '--use-rewrites=1', '--backend-frontname=panel',
    '--search-engine=opensearch', '--opensearch-host=' . $e('SEARCH_HOST'), '--opensearch-port=9200', '--opensearch-index-prefix=' . $e('DB_NAME')];
// Второй шаг входа стенду не пройти: выключаем те его модули, что есть в сборке.
$off = array_filter(['Magento_AdminAdobeImsTwoFactorAuth' => 'admin-adobe-ims-two-factor-auth', 'Magento_TwoFactorAuth' => 'two-factor-auth'], fn($d) => glob("vendor/*/module-$d"));
$off && $argv[] = $_SERVER['argv'][] = '--disable-modules=' . implode(',', array_keys($off));
'''


class Recipe(PhpApp):
    versions = ("4.1.0", "4.2.0")
    services = ("mariadb", "opensearch")
    variants = ("p",)
    root = "pub"
    stored = ("/data/env.php",)
    links = {"var": "/data/var", "pub/media": "/data/media", "app/etc/env.php": "/data/env.php"}
    dirs = ("/data/var", "/data/media")
    php = ("memory_limit=1G",)
    # Входная точка отдаёт версию этого выпуска; страница прежнего просит прежнюю.
    rules = "if (preg_match('#^/static/version\\d+(/.*)$#', $path, $m)) { header('Location: /static' . str_replace('%2F', '/', rawurlencode($m[1])), true, 302); return true; }"

    def locations(self, code):
        version = code / "pub/static/deployed_version.txt"
        return {f"/static/version{version.read_text().strip()}/": "static/"} if version.exists() else {}
    memory = 1024
    writable = True
    names = 40000

    def build(self, b):
        b.sh("rmdir $OUT; mkdir -p $OUT")
        self.composer(b, f"composer config -g policy.advisories.block false; composer create-project --no-interaction --no-progress --ignore-platform-reqs --repository-url=https://repo.mage-os.org/ mage-os/project-community-edition=={b.v} . && rm -rf .git")
        # Классы и статику готовит сборка: ей нужны база и поиск.
        stand("start", "opensearch", "mariadb")
        stand("app", "magentobuild", "61")
        (b.tmp / "i.php").write_text("<?php\n$e = fn($n) => getenv($n);\nchdir('/app/magento');\n$step = $argv[1];\n" + INSTALL + r'''
if ($step !== 'install') { $argv = $_SERVER['argv'] = ['bin/magento', ...array_slice($argv0 = $_SERVER['STEP'] ? explode(' ', $_SERVER['STEP']) : [], 0)]; }
$_SERVER['argc'] = $argc = count($argv);
require 'app/bootstrap.php';
exit((new Magento\Framework\Console\Cli('Magento CLI'))->run());
''')
        pw, base = password(), base_dir("php4")
        for step in ("install", "setup:di:compile", "setup:static-content:deploy -f en_US"):
            jail = " ".join(f"--ro-bind {x} /{x.name}" for x in base.iterdir() if x.name != "data")
            b.sh(f'bwrap {jail} --dev /dev --proc /proc --tmpfs /tmp --bind "$OUT" /app/magento --ro-bind "$PWD/i.php" /app/i.php --clearenv --setenv STEP "{step}" --setenv HOME /tmp --setenv PATH /bin --setenv SITE_URL http://localhost --setenv DB_HOST 127.0.0.1 --setenv SEARCH_HOST 127.0.0.1 '
                 f'--setenv DB_NAME magentobuild --setenv DB_USER magentobuild --setenv DB_PASSWORD {pw} --setenv ADMIN_PASSWORD Build-1234567 /bin/php -d wsos.code_dirs={self.code} -d memory_limit=3G -d max_execution_time=0 /app/i.php {step.split()[0]} >i.log 2>&1 || {{ grep -v "\\[--" i.log | tail -c 700; exit 1; }}')
        b.sh("rm -rf $OUT/var $OUT/app/etc/env.php; cp -a $OUT/pub/media $OUT/_media")
        self.finish(b, r'''
$root = dirname(__DIR__);
wsos_copy("$root/_media", '/data/media');
chdir($root);
$e = fn($n) => getenv($n);
''' + INSTALL + r'''
if (is_file('/data/done')) { $argv = $_SERVER['argv'] = ['bin/magento', 'setup:upgrade', '--keep-generated', '--no-interaction']; }
$_SERVER['argc'] = $argc = count($argv);
require 'app/bootstrap.php';
$code = (new Magento\Framework\Console\Cli('Magento CLI'))->doRun(new Symfony\Component\Console\Input\ArgvInput($argv), new Symfony\Component\Console\Output\ConsoleOutput());
if ($code) { exit($code); }
if (!is_file('/data/done')) { file_put_contents('/data/env.php', str_replace("'MAGE_MODE' => 'default'", "'MAGE_MODE' => 'production'", file_get_contents('/data/env.php'))); }
touch('/data/done');
''')

    def env(self, v):
        return super().env(v) | {"SEARCH_HOST": self.target.host}

    def setup(self, s):
        s.http.headers["Authorization"] = "Bearer " + s.http("POST", "/rest/V1/integration/admin/token", {"username": "root1", "password": s.admin + "1a"}, timeout=90).json

    def main(self, s):
        self.write(s, "hello")
        assert self.has(s, "hello")
        s.http("GET", "/", timeout=90).find("(<html|<!doctype html)")

    def write(self, s, mark):
        s.http("POST", "/rest/V1/products", {"product": {"sku": mark, "name": mark, "price": 5, "attribute_set_id": 4, "type_id": "simple", "status": 1, "visibility": 4}}, timeout=30)

    def has(self, s, mark):
        return s.http("GET", f"/rest/V1/products/{mark}", ok=None, timeout=30).status == 200
