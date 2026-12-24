"""Общее для сервисов на PHP: `php -S` в двух экземплярах, код только на чтение,
данные — ссылками в /data, установка — заданием перед стартом."""
import json, re, subprocess
from group import App, DB, Failed, NAME

ROUTER = r'''<?php
// PHP выполняется только из выпуска: загруженный .php лежит в /data и не запустится.
$root = {ROOT};
$deny = {DENY};
$front = {FRONT};
$path = rawurldecode(strtok($_SERVER['REQUEST_URI'], '?') ?: '/');
if ($path === '/healthz') { echo 'ok'; return true; }
if (str_contains($path, "\0") || str_contains($path, '//') || preg_match('#^/_stand(/|$)#', $path) || preg_match('#(^|/)\.(?!well-known/)#', $path) || ($deny && preg_match($deny, $path))) {
    http_response_code(404);
    return true;
}
{RULES}
$script = null; $info = '';
if (preg_match('#^(.+?\.php)(/.*)?$#', $path, $m) && is_file($root . $m[1])) { [$script, $info] = [$m[1], $m[2] ?? '']; }
elseif (is_dir($root . $path) && is_file($root . rtrim($path, '/') . '/index.php')) {
    if (!str_ends_with($path, '/')) { header('Location: ' . $path . '/', true, 301); return true; }
    $script = $path . 'index.php';
}
if ($script === null && is_file($root . $path)) {
    if (preg_match('#\.(php\d?|phtml|phar|inc)$#i', $path)) { http_response_code(404); return true; }
    return false;
}
if ($script === null) { $script = $front; $info = $front === '/index.php' ? '' : $info; }
if (!str_starts_with((string) realpath($root . $script), '/app/')) { http_response_code(404); return true; }
if (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https') { $_SERVER['HTTPS'] = 'on'; }
// php -S сообщает порт экземпляра, а он у каждого свой: GLPI строит по нему имя
// куки сеанса. Нужен тот, что видит посетитель.
$_SERVER['SERVER_PORT'] = preg_match('/:(\d+)$/', $_SERVER['HTTP_HOST'] ?? '', $m) ? $m[1] : (isset($_SERVER['HTTPS']) ? '443' : '80');
$_SERVER['PHP_CLI_ROUTER'] = true;
$_SERVER['SCRIPT_NAME'] = $script;
$_SERVER['PHP_SELF'] = $script . $info;
if ($info !== '') { $_SERVER['PATH_INFO'] = $info; } else { unset($_SERVER['PATH_INFO']); }
$_SERVER['SCRIPT_FILENAME'] = $root . $script;
chdir(dirname($root . $script));
require $root . $script;
return true;
'''

COPY = r'''
// Собранный кэш — свой у каждой версии: после отката прежний код не прочтёт
// чужой, а перезагрузка не ждёт сборки заново. $warm возвращает код выхода.
function wsos_cache(string $link, callable $warm): void {
    $dir = readlink($link);
    if (is_file("$dir/.ready")) { return; }
    is_dir($dir) || mkdir($dir, 0755, true);
    $warm() === 0 || exit(1);
    touch("$dir/.ready");
}
function wsos_copy(string $from, string $to): void {
    is_dir($to) || mkdir($to, 0755, true);
    foreach (array_diff(scandir($from), ['.', '..']) as $n) {
        if (is_dir("$from/$n") && !is_link("$from/$n")) { wsos_copy("$from/$n", "$to/$n"); } elseif (!file_exists("$to/$n")) { copy("$from/$n", "$to/$n"); }
    }
}
foreach ({DIRS} as $d) { is_dir($d) || mkdir($d, 0755, true); }
// Адрес базы, записанный при установке: вариант T подключается по имени.
$old = array_diff(explode(',', getenv('DB_HOSTS') ?: ''), [getenv('DB_HOST'), '']);
foreach ($old ? {STORED} : [] as $f) {
    if (is_file($f) && ($was = file_get_contents($f)) !== ($now = str_replace($old, getenv('DB_HOST'), $was))) { file_put_contents($f, $now); }
}
'''


class PhpApp(App):
    profile = "php"
    services = ("mariadb",)
    health = "/healthz"
    root = ""                 # каталог сайта внутри /app/ИМЯ
    front = "/index.php"
    deny = ""                 # закрытые пути, выражение PHP с разделителями
    rules = ""                # код PHP перед выбором файла: меняет $path
    dirs = ()                 # каталоги в /data
    links = {}                # путь в коде: куда ведёт
    stored = ()               # файлы /data, где установщик записал адрес базы
    memory = 320
    writable = False          # установщик пишет рядом с собой: копия кода только у задания
    instances = 2
    php = ()                  # ключи -d
    # Откуда PHP выполняет код. Собранный кэш многих приложений — в /data и /tmp;
    # рецепту без него хватит "/app".
    code = "/app:/usr/share/php84:/data:/tmp"
    names = 20000             # data_files: 2048 имён по умолчанию мало уже для MODX и OpenCart

    def finish(self, b, setup):
        home = f"/app/{self.name}"
        for path, to in self.links.items():
            b.sh(f'rm -rf "$OUT/{path}"; mkdir -p "$(dirname "$OUT/{path}")"; ln -s "{to}" "$OUT/{path}"')
        (b.out / "_stand").mkdir(exist_ok=True)
        root = home + ("/" + self.root if self.root else "")
        (b.out / "_stand/router.php").write_text(ROUTER.replace("{ROOT}", json.dumps(root)).replace("{DENY}", php(self.deny)).replace("{FRONT}", php(self.front)).replace("{RULES}", self.rules))
        (b.out / "_stand/setup.php").write_text("<?php\n" + COPY.replace("{DIRS}", "[" + ", ".join(php(d) for d in ("/data/tmp", *self.dirs)) + "]").replace("{STORED}", "[" + ", ".join(php(f) for f in self.stored) + "]") + setup)

    def composer(self, b, command):
        b.sh("docker run --rm -u 0 -e COMPOSER_ALLOW_SUPERUSER=1 -e COMPOSER_CACHE_DIR=/cache -v /srv/apps/composer:/cache "
             f'-v "$OUT":/app -w /app composer:2 sh -c {json.dumps(command)}')

    def env(self, v):
        t = self.target
        return ({"DB_HOSTS": f"{DB},{NAME}"} if v == "p" else {}) | {"DB_HOST": t.host if v == "p" else "127.0.0.1", "DB_PORT": "3306", "DB_NAME": self.name, "DB_USER": self.name, "DB_PASSWORD": self.pw,
                "SITE_URL": self.site, "ADMIN_PASSWORD": "Stand-" + self.pw[:20]}

    def programs(self, v):
        flags = sum((["-d", x] for x in (f"wsos.code_dirs={self.code}", *self.php)), [])
        common = {"env": self.env(v), "file_locks": True, "data_files": self.names}
        if v == "l" and "mariadb" in self.services:
            common |= {"outbound": ["127.0.0.1:3306"], "after": ["mariadb"]}
        here = f"/app/{self.name}"
        job = dict(job=True, command=["/bin/php", "-d", "memory_limit=512M", "-d", "max_execution_time=0", *flags, f"{here}/_stand/setup.php"], memory_mib=768, timeout_s=900, **common)
        if self.writable:
            job["writable"] = [here]
        docroot = here + ("/" + self.root if self.root else "")
        return {"setup": job, "": dict(command=["/bin/php", *flags, "-S", "127.0.0.1:{PORT}", "-t", docroot, f"{here}/_stand/router.php"],
                                      instances=self.instances, memory_mib=self.memory, **common)}


def php(s):
    return "'" + s.replace("\\", "\\\\").replace("'", "\\'") + "'"
