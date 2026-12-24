"""1С-Битрикс «Управление сайтом»: код и страницы — в выпуске, инфоблоки — в MySQL,
кэш — в Valkey, загрузки — в /data.

Пакет берут на сайте производителя, а мастер установки требует принять лицензию,
поэтому рецепт ждёт готовое: установленный сайт (site.tar.gz) и дамп базы
(base.sql.gz) в /srv/apps/bitrix."""
import json, pathlib, re
from _php import PhpApp
from group import Failed

READY = pathlib.Path("/srv/apps/bitrix")
SETTINGS = r'''<?php
// Доступы — из окружения программы: в выпуске их нет.
$v = fn($x) => ['value' => $x, 'readonly' => true];
$valkey = ['host' => getenv('REDIS_HOST'), 'port' => getenv('REDIS_PORT'), 'password' => getenv('REDIS_PASSWORD')];
return [
    'cache_flags' => $v(['config_options' => 3600.0]),
    'cookies' => $v(['secure' => false, 'http_only' => true]),
    'exception_handling' => $v(['debug' => (bool) getenv('BX_DEBUG'), 'handled_errors_types' => 4437, 'exception_errors_types' => 4437, 'ignore_silence' => false,
        'assertion_throws_exception' => true, 'assertion_error_type' => 256, 'log' => null]),
    'connections' => $v(['default' => ['host' => getenv('DB_HOST') . ':' . getenv('DB_PORT'), 'database' => getenv('DB_NAME'), 'login' => getenv('DB_USER'),
        'password' => getenv('DB_PASSWORD'), 'options' => 2.0, 'className' => '\\Bitrix\\Main\\DB\\MysqliConnection']]),
    'crypto' => $v(['crypto_key' => getenv('CRYPTO_KEY')]),
    // Файловый кэш Битрикс пишет как PHP и подключает: вне выпуска такой код не выполнится.
    'cache' => $v(['type' => ['class_name' => '\\Bitrix\\Main\\Data\\CacheEngineRedis', 'extension' => 'redis'], 'redis' => $valkey, 'sid' => getenv('DB_NAME') . '#']),
    'session' => $v(['mode' => 'default', 'handlers' => ['general' => ['type' => 'database']]]),
    'messenger' => $v(['run_mode' => null, 'shuffle' => true, 'brokers' => ['default' => ['type' => 'db',
        'params' => ['table' => 'Bitrix\\Main\\Messenger\\Internals\\Storage\\Db\\Model\\MessengerMessageTable']]], 'queues' => []]),
];
'''


class Recipe(PhpApp):
    versions = ("26.150.0", "26.150.0")
    services = ("mysql", "valkey")
    variants = ("p",)
    code = "/app"
    guest = True
    front = "/bitrix/urlrewrite.php"
    deny = "#^/(upload/.*\\.php|bitrix/(modules|local_cache|stack_cache|managed_cache|php_interface|updates|backup)(/|$))#"
    dirs = ("/data/cache", "/data/managed_cache", "/data/stack_cache", "/data/tmpfiles")
    links = {"upload": "/data/upload", "bitrix/cache": "/data/cache", "bitrix/managed_cache": "/data/managed_cache", "bitrix/stack_cache": "/data/stack_cache", "bitrix/tmp": "/data/tmpfiles"}
    php = ("memory_limit=512M", "max_input_vars=10000", "short_open_tag=1", "session.save_path=/tmp")
    memory = 640
    names = 20000

    def build(self, b):
        if not (READY / "site.tar.gz").exists():
            raise Failed(f"нет установленного сайта в {READY}")
        b.sh(f'tar -xzf {READY}/site.tar.gz -C "$OUT" --no-same-owner; mkdir -p "$OUT/_stand"; mv "$OUT/upload" "$OUT/_stand/upload"; zcat {READY}/base.sql.gz >"$OUT/_stand/base.sql"')
        (b.out / "bitrix/.settings.php").write_text(SETTINGS)
        conn = b.out / "bitrix/php_interface/dbconn.php"
        conn.write_text(conn.read_text().replace("<?php\n", "<?php\ndefine('BX_TEMPORARY_FILES_DIRECTORY', '/data/tmpfiles');\n// Агенты запускает задание, а не посетитель.\ndefine('BX_CRONTAB_SUPPORT', true);\n", 1))
        self.finish(b, r'''
// Битрикс и при своей ошибке выходит с кодом 0: успех — только дойдя до конца.
$done = false;
register_shutdown_function(function () use (&$done) { if (!$done) { fwrite(STDERR, "установка не дошла до конца\n"); exit(1); } });
putenv('BX_DEBUG=1');
wsos_copy(__DIR__ . '/upload', '/data/upload');
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
$db = new mysqli(getenv('DB_HOST'), getenv('DB_USER'), getenv('DB_PASSWORD'), getenv('DB_NAME'), (int) getenv('DB_PORT'));
if (!$db->query("SHOW TABLES LIKE 'b_wsos_ready'")->num_rows) {
    $db->multi_query(file_get_contents(__DIR__ . '/base.sql'));
    do { if ($r = $db->store_result()) { $r->free(); } } while ($db->more_results() && $db->next_result());
    // Метки, по которым сбрасывается кэш, — в базе: кэш прежней базы новая не
    // сбросит никогда. Номер базы Valkey Битрикс не выбирает, ключи — по имени.
    $valkey = new Redis();
    $valkey->connect(getenv('REDIS_HOST'), (int) getenv('REDIS_PORT'), 5);
    $valkey->auth(getenv('REDIS_PASSWORD'));
    $valkey->setOption(Redis::OPT_SCAN, Redis::SCAN_RETRY);
    for ($i = null; ($keys = $valkey->scan($i, getenv('DB_NAME') . '#*', 1000)) !== false;) { $valkey->del($keys); }
    $db->query('CREATE TABLE b_wsos_ready (id INT PRIMARY KEY)');
    fwrite(STDERR, "база загружена\n"); // вывод до сеанса Битрикс считает ошибкой
}
$db->close();
$_SERVER['DOCUMENT_ROOT'] = dirname(__DIR__);
define('NO_KEEP_STATISTIC', true); define('NOT_CHECK_PERMISSIONS', true); define('BX_NO_ACCELERATOR_RESET', true);
require $_SERVER['DOCUMENT_ROOT'] . '/bitrix/modules/main/include/prolog_before.php';
// Сведения о склейке CSS и JS Битрикс держит файлами PHP в кэше и подключает: вне
// выпуска они не читаются, и каждая страница склеивала бы заново.
foreach (['optimize_css_files', 'optimize_js_files'] as $o) { Bitrix\Main\Config\Option::set('main', $o, 'N'); }
$user = new CUser();
$user->Update(1, ['PASSWORD' => getenv('ADMIN_PASSWORD'), 'CONFIRM_PASSWORD' => getenv('ADMIN_PASSWORD')]) || throw new Exception(strip_tags($user->LAST_ERROR));
$done = true;
echo "Битрикс ", SM_VERSION, " готов\n";
''')

    def env(self, v):
        t = self.target
        return super().env(v) | {"DB_PORT": str(t.port("mysql")), "REDIS_HOST": t.host, "REDIS_PORT": str(t.port("valkey")), "REDIS_PASSWORD": self.pw, "CRYPTO_KEY": self.pw[:16]}

    def programs(self, v):
        p = super().programs(v)
        flags = p[""]["command"][1:p[""]["command"].index("-S")]
        p["agents"] = {**p["setup"], "command": ["/bin/php", *flags, "/app/bitrix/bitrix/modules/main/tools/cron_events.php"], "schedule": "* * * * *", "before": None, "timeout_s": 300}
        return p

    def setup(self, s):
        s.http.jar.clear()
        # Ответ на вход — вызов сценария страницы; ошибка — в его параметре.
        answer = s.http("POST", "/bitrix/admin/index.php?lang=ru", form={"AUTH_FORM": "Y", "TYPE": "AUTH", "USER_LOGIN": "admin", "USER_PASSWORD": s.admin, "Login": "Y"}, timeout=60).text
        page = s.http("GET", "/bitrix/admin/index.php?lang=ru", timeout=60).text
        sid = re.search(r"['\"]?bitrix_sessid['\"]?\s*[:=]\s*['\"](\w+)", page)
        if not sid or 'name="USER_PASSWORD"' in page:
            raise Failed("нет входа: " + re.sub(r"<[^>]+>|\s+", " ", answer)[:200])
        s.memo["sessid"] = sid[1]
        # Номер инфоблока новостей — из списка в меню.
        s.memo["news"] = re.search(r"IBLOCK_ID=(\d+)&(?:amp;)?type=news", s.http("GET", "/bitrix/admin/iblock_admin.php?type=news&lang=ru&admin=N").text)[1]

    def main(self, s):
        s.http("GET", "/").find("(Мебельная компания)")
        products = s.http("GET", "/products/").find(r'href="(/products/\d+/)"')
        image = s.http("GET", products).find(r'src="(/upload/[^"]+\.(?:jpg|png|gif))"')
        assert len(s.http("GET", image).body) > 500
        self.write(s, "hello-bitrix")
        s.http("GET", "/news/").find("(hello-bitrix)")
        s.http("GET", "/bitrix/admin/").find("(adm-)")

    def write(self, s, mark):
        n = s.memo["news"]
        s.http("POST", f"/bitrix/admin/iblock_element_edit.php?IBLOCK_ID={n}&type=news&lang=ru", form={"sessid": s.memo["sessid"], "Update": "Y", "save": "Y", "ID": "0", "IBLOCK_ID": n,
               "type": "news", "lang": "ru", "from": "", "IBLOCK_SECTION_ID": "0", "ACTIVE": "Y", "NAME": mark, "PREVIEW_TEXT": mark, "PREVIEW_TEXT_TYPE": "text"}, timeout=20)

    def has(self, s, mark):
        # На странице несколько новостей: старые — на следующих.
        for n in range(1, 60):
            page = s.http("GET", "/news/" + (f"?PAGEN_1={n}" if n > 1 else ""), ok=None).text
            if mark in page or f"PAGEN_1={n + 1}" not in page:
                break
        return mark in page
