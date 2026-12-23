"""SuiteCRM 8: оболочка на Symfony и прежний код рядом."""
import json
from _php import PhpApp


# Имя пользователя прежний код спрашивает у программы whoami: запускать её нечем.
WHOAMI = "function_exists('exec') || eval('function exec($c, &$o = null, &$r = null) { return $c === \"whoami\" ? \"root\" : false; }');"


class Recipe(PhpApp):
    versions = ("8.10.3", "8.10.4")
    root = "public"
    stored = ("/data/legacy/config.php",)
    links = {"logs": "/data/logs", "tmp": "/data/tmp", "public/legacy/cache": "/data/legacy/cache", "public/legacy/custom": "/data/legacy/custom", "public/legacy/upload": "/data/legacy/upload",
             "public/legacy/config.php": "/data/legacy/config.php", "public/legacy/config_override.php": "/data/legacy/config_override.php",
             "public/legacy/suitecrm.log": "/data/legacy/suitecrm.log", "public/legacy/install.log": "/data/legacy/install.log"}
    dirs = ("/data/logs", "/data/legacy/cache", "/data/legacy/custom", "/data/legacy/upload", "/data/sessions")
    deny = "#^/legacy/(cache/(?!.*\\.(js|css|png|gif|svg)$)|custom|upload|config|install|vendor)#"
    rules = WHOAMI
    php = ("memory_limit=512M", "variables_order=EGPCS", "session.save_path=/data/sessions")
    memory = 640
    writable = True
    names = 40000

    def build(self, b):
        b.unpack(f"https://github.com/SuiteCRM/SuiteCRM-Core/releases/download/v{b.v}/SuiteCRM-{b.v}.zip")
        b.sh("mkdir $OUT/_orig; for d in cache custom upload; do cp -a $OUT/public/legacy/$d $OUT/_orig/$d; done; cp $OUT/.env $OUT/_env; sed -i \"s#'/.env'#'/_env'#\" $OUT/config/bootstrap.php; grep -q '/_env' $OUT/config/bootstrap.php; "
             "sed -i \"s#'project_dir' => dirname(__DIR__, 1),#& 'dotenv_path' => '_env',#\" $OUT/vendor/autoload_runtime.php; grep -q dotenv_path $OUT/vendor/autoload_runtime.php")  # файлы .env* в выпуск не идут
        self.links = Recipe.links | {"cache": f"/data/cache-{b.v}"}
        self.finish(b, WHOAMI + r'''
$root = dirname(__DIR__);
foreach (['cache', 'custom', 'upload'] as $d) { wsos_copy("$root/_orig/$d", "/data/legacy/$d"); }
chdir($root);
$e = fn($n) => getenv($n);
// Кэш собирает задание: вместе с ним Symfony заново раскладывает public/extensions,
// а веб-процессу запись в код запрещена.
$run = function ($input) {
    require_once 'vendor/autoload.php';
    require_once 'config/bootstrap.php';
    $app = new Symfony\Bundle\FrameworkBundle\Console\Application(new App\Kernel('prod', false));
    $app->setAutoExit(false);
    return $app->run($input());
};
$warm = fn() => wsos_cache("$root/cache", fn() => $run(fn() => new Symfony\Component\Console\Input\ArrayInput(['command' => 'cache:clear', '--no-interaction' => true])));
if (is_file('/data/done')) { $warm(); exit(0); }
$_SERVER['argv'] = $argv = ['bin/console', 'suitecrm:app:install', '-u', 'root1', '-p', $e('ADMIN_PASSWORD'), '-U', $e('DB_USER'), '-P', $e('DB_PASSWORD'), '-H', $e('DB_HOST'), '-Z', $e('DB_PORT'), '-N', $e('DB_NAME'), '-S', $e('SITE_URL'), '-d', 'no', '-W', 'true', '--no-interaction'];
$_SERVER['argc'] = $argc = count($argv);
is_dir(readlink('cache')) || mkdir(readlink('cache'));
$code = $run(fn() => new Symfony\Component\Console\Input\ArgvInput($argv));
echo 'install: ', $code, "\n";
is_file('/data/legacy/config.php') || exit(1);
// Расширение redis в среде есть, а сервера у этой программы нет: кэш — в файлах.
file_put_contents('/data/legacy/config_override.php', "<?php\n\$sugar_config['external_cache_disabled_redis'] = true;\n\$sugar_config['external_cache_disabled'] = true;\n");
touch('/data/done');
$warm();
''')

    def env(self, v):
        t = super().env(v)
        return t | {"APP_ENV": "prod", "APP_DEBUG": "0", "APP_SECRET": self.pw, "DATABASE_URL": f"mysql://{self.name}:{self.pw}@{t['DB_HOST']}:3306/{self.name}?serverVersion=11.4.0-MariaDB&charset=utf8mb4"}

    def setup(self, s):
        s.http.jar.clear()
        s.http("GET", "/session-status", ok=None, timeout=60)
        self.csrf(s)
        s.http("POST", "/login", {"username": "root1", "password": s.admin}, timeout=60)
        self.csrf(s)

    def csrf(self, s):
        s.http.headers["X-XSRF-TOKEN"] = next((c.value for c in s.http.jar if c.name == "XSRF-TOKEN"), "")

    def main(self, s):
        self.write(s, "hello")
        assert self.has(s, "hello"), s.last + s.saved
        s.http("GET", "/").find("(<html|<!DOCTYPE html|<!doctype html)")

    def write(self, s, mark):
        q = "mutation saveRecord($input: saveRecordInput!) { saveRecord(input: $input) { record { _id attributes } } }"
        a = s.http("POST", "/api/graphql", {"operationName": "saveRecord", "query": q, "variables": {"input": {"module": "accounts", "attributes": {"name": mark}}}}, timeout=20).json
        s.saved = json.dumps(a)[:300]
        assert not a.get("errors"), json.dumps(a)[:300]

    def has(self, s, mark):
        q = "query getRecordList($module: String!, $criteria: Iterable, $offset: Int, $limit: Int, $sort: Iterable) { recordList(module: $module, criteria: $criteria, offset: $offset, limit: $limit, sort: $sort) { records meta } }"
        a = s.http("POST", "/api/graphql", {"operationName": "getRecordList", "query": q, "variables": {"module": "accounts", "criteria": {"filters": {"name": {"field": "name", "operator": "=", "values": [mark]}}}, "offset": 0, "limit": 5, "sort": {}}}, timeout=20)
        s.last = a.text[:400]
        return mark in a.text
