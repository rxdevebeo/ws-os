"""Shopware 6: панель и витрина, метки через API."""
from _php import PhpApp


class Recipe(PhpApp):
    versions = ("6.7.17.0", "6.7.17.1")
    root = "public"
    links = {"var": "/data/var", "files": "/data/files", "public/theme": "/data/public/theme", "public/media": "/data/public/media", "public/thumbnail": "/data/public/thumbnail", "public/sitemap": "/data/public/sitemap", "install.lock": "/data/install.lock"}
    dirs = ("/data/var", "/data/files", "/data/public/theme", "/data/public/media", "/data/public/thumbnail", "/data/public/sitemap")
    php = ("memory_limit=512M", "variables_order=EGPCS")
    memory = 640
    names = 40000
    usual = r"write to /app/shopware/vendor/symfony/cache/.* refused"  # свои файлы — замки: открывает r+, затем r

    def build(self, b):
        b.sh("rmdir $OUT; mkdir -p $OUT")
        self.composer(b, f"composer config -g policy.advisories.block false; composer create-project --no-scripts --no-interaction --no-progress --ignore-platform-reqs shopware/production:v{b.v} . && composer require -W --no-scripts --no-interaction --ignore-platform-reqs shopware/core:{b.v} shopware/administration:{b.v} shopware/storefront:{b.v} shopware/elasticsearch:{b.v} && "
                         "composer config extra.runtime.disable_dotenv --json true && composer dump-autoload -o --no-scripts --ignore-platform-reqs && rm -rf .git .env")
        b.sh("""cd $OUT/public; mkdir -p bundles; for x in administration storefront; do cp -a $OUT/vendor/shopware/$x/Resources/public bundles/$x; done; cp -a $OUT/vendor/shopware/core/Framework/Resources/public bundles/framework 2>/dev/null || true; ls bundles""")
        self.finish(b, r'''
chdir(dirname(__DIR__));
$_SERVER['PROJECT_ROOT'] = getcwd();
$loader = require 'vendor/autoload.php';
$run = function (array $a) use ($loader) {
    $k = Shopware\Core\Framework\Adapter\Kernel\KernelFactory::create('prod', false, $loader, new Shopware\Core\Framework\Plugin\KernelPluginLoader\StaticKernelPluginLoader($loader));
    $app = new Symfony\Bundle\FrameworkBundle\Console\Application($k);
    $app->setAutoExit(false);
    $code = $app->run(new Symfony\Component\Console\Input\ArrayInput($a + ['--no-interaction' => true]));
    echo $a['command'], ': ', $code, "\n";
    $code && exit($code);
};
if (!is_file('/data/done')) {
    $run(['command' => 'system:install', '--force' => true, '--basic-setup' => true, '--shop-name' => 'Stand', '--shop-email' => 'r@example.com', '--shop-locale' => 'en-GB', '--shop-currency' => 'EUR', '--skip-assets-install' => true]);
    touch('/data/done');
} else { $run(['command' => 'system:update:finish', '--skip-asset-build' => true]); }
''')

    def env(self, v):
        t = super().env(v)
        return t | {"APP_ENV": "prod", "APP_DEBUG": "0", "APP_SECRET": self.pw, "INSTANCE_ID": self.pw[:32], "APP_URL": self.site, "DATABASE_URL": f"mysql://{self.name}:{self.pw}@{t['DB_HOST']}:3306/{self.name}", "MAILER_DSN": "null://null",
                    "LOCK_DSN": "flock", "MESSENGER_TRANSPORT_DSN": "doctrine://default?auto_setup=false", "MESSENGER_TRANSPORT_LOW_PRIORITY_DSN": "doctrine://default?auto_setup=false&queue_name=low_priority", "MESSENGER_TRANSPORT_FAILURE_DSN": "doctrine://default?queue_name=failed",
                    "OPENSEARCH_URL": "", "SHOPWARE_ES_ENABLED": "0", "ADMIN_OPENSEARCH_URL": "", "SHOPWARE_ADMIN_ES_ENABLED": "0", "SHOPWARE_HTTP_CACHE_ENABLED": "1", "SHOPWARE_HTTP_DEFAULT_TTL": "7200", "BLUE_GREEN_DEPLOYMENT": "0", "COMPOSER_HOME": "/tmp", "SHOPWARE_CACHE_ID": "docker", "STOREFRONT_PROXY_URL": "http://localhost"}

    def setup(self, s):
        a = s.http("POST", "/api/oauth/token", {"client_id": "administration", "grant_type": "password", "scopes": "write", "username": "admin", "password": "shopware"}, timeout=60)
        s.http.headers |= {"Authorization": "Bearer " + a.json["access_token"], "Accept": "application/json"}

    def main(self, s):
        self.write(s, "hello")
        assert self.has(s, "hello")
        s.http("GET", "/admin", timeout=60).find("(<html|<!DOCTYPE html|<!doctype html)")
        s.http("GET", "/", timeout=60, headers={"Accept": "text/html"}).find("(<html)")

    def write(self, s, mark):
        s.http("POST", "/api/tag", {"name": mark}, timeout=15)

    def has(self, s, mark):
        return bool(s.http("POST", "/api/search/tag", {"filter": [{"type": "equals", "field": "name", "value": mark}]}).json["data"])
