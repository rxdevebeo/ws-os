<?php
// Маршрутизатор `php -S` для WordPress: файлы отдаёт сервер PHP, остальное —
// index.php (постоянные ссылки). Служебные файлы и PHP в загрузках закрыты.
$path = rawurldecode(strtok($_SERVER['REQUEST_URI'], '?') ?: '/');
if ($path === '/healthz') {
    echo 'ok';
    return true;
}
// Повторный слэш файловая система схлопывает, а выражения ниже — нет.
if (str_contains($path, '//') || str_contains($path, "\0") || str_contains($path, '/.')
    || preg_match('#^/wp-content/uploads/.*\.(php|phtml|phar)$#i', $path)
    || preg_match('#\.(sqlite|sql|log)$#i', $path) || $path === '/wp-config.php') {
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
if ($path !== '/index.php' && is_file($file)) {
    if (str_ends_with($file, '.php')) {
        $_SERVER['SCRIPT_NAME'] = $_SERVER['PHP_SELF'] = $path;
        $_SERVER['SCRIPT_FILENAME'] = $file;
        chdir(dirname($file));
        require $file;
        return true;
    }
    return false;
}
$_SERVER['SCRIPT_NAME'] = $_SERVER['PHP_SELF'] = '/index.php';
$_SERVER['SCRIPT_FILENAME'] = __DIR__ . '/index.php';
require __DIR__ . '/index.php';
