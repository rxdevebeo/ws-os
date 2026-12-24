<?php
// Общая часть маршрутизатора `php -S` для готовых систем: файлы
// сайта отдаёт входная точка, загрузки — send.php, остальное — index.php. PHP выполняется только из
// списка $scripts: загруженный .php не запустится и не отдастся. Подключается
// из маршрутизатора системы: `return require …`; до этого заданы
//   $root     каталог сайта        $scripts  пути, которые можно выполнять
//   $deny     закрытые пути (регулярное выражение)
//   $uploads  каталог загрузок в /data, с «/» в конце
$path = rawurldecode(strtok($_SERVER['REQUEST_URI'], '?') ?: '/');
if ($path === '/healthz') {
    echo 'ok';
    return true;
}
$script = '/index.php';
foreach ($scripts as $s) {
    if ($path === $s || str_starts_with($path, "$s/")) {
        $script = $s;
    }
}
// Повторный слэш файловая система схлопывает, а выражения $deny — нет.
$closed = str_contains($path, "\0") || str_contains($path, '//') || preg_match('#(^|/)\.(?!well-known/)#', $path) || preg_match($deny, $path);
$php = preg_match('#\.(php\d?|phtml|phar)$#i', $path) && $script === '/index.php' && $path !== '/index.php';
if ($closed || $php && is_file($root . $path)) {
    http_response_code(404);
    return true;
}
if ($path !== $script && is_file($root . $path)) {
    require __DIR__ . '/send.php';
    return wsos_send($root . $path, $uploads);
}
if (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https') {
    $_SERVER['HTTPS'] = 'on'; // TLS снимает входная точка
}
$_SERVER['SCRIPT_NAME'] = $_SERVER['PHP_SELF'] = $script;
$_SERVER['SCRIPT_FILENAME'] = $root . $script;
chdir(dirname($root . $script));
require $root . $script;
return true;
