<?php
// Маршрутизатор `php -S` для WordPress: файлы сайта отдаёт входная точка,
// загрузки — send.php, остальное — index.php (постоянные ссылки). Служебные файлы закрыты, PHP выполняется
// только из выпуска: загрузки лежат на томе, и их .php не запустится.
$path = rawurldecode(strtok($_SERVER['REQUEST_URI'], '?') ?: '/');
if ($path === '/healthz') {
    echo 'ok';
    return true;
}
// Повторный слэш файловая система схлопывает, а выражения ниже — нет.
if (str_contains($path, '//') || str_contains($path, "\0") || str_contains($path, '/.')) {
    http_response_code(404);
    return true;
}
$file = __DIR__ . $path;
if (is_dir($file)) {
    if (!str_ends_with($path, '/')) {
        header("Location: $path/", true, 301);
        return true;
    }
    $path .= 'index.php';
    $file .= 'index.php';
}
// Проверка — по тому файлу, который откроется: после index.php каталога и по
// настоящему пути, а не по ссылке. `s`: в имени бывает и перевод строки.
$php = preg_match('#\.(php\d?|phtml|phar)$#iD', $path) && is_file($file);
if ($php && !str_starts_with((string) realpath($file), __DIR__ . '/')
    || preg_match('#^/wp-content/uploads/.*\.(php\d?|phtml|phar)$#isD', $path)
    || preg_match('#\.(sqlite|sql|log)$#i', $path) || $path === '/wp-config.php') {
    http_response_code(404);
    return true;
}
if ($path !== '/index.php' && is_file($file)) {
    if (str_ends_with($file, '.php')) {
        $_SERVER['SCRIPT_NAME'] = $_SERVER['PHP_SELF'] = $path;
        $_SERVER['SCRIPT_FILENAME'] = $file;
        chdir(dirname($file));
        require $file;
        return true;
    }
    require __DIR__ . '/.wsos/send.php';
    return wsos_send($file, '/data/uploads/');
}
$_SERVER['SCRIPT_NAME'] = $_SERVER['PHP_SELF'] = '/index.php';
$_SERVER['SCRIPT_FILENAME'] = __DIR__ . '/index.php';
require __DIR__ . '/index.php';
