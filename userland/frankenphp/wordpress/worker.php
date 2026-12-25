<?php
// WordPress в режиме worker: поток загружает ядро, плагины и тему заранее,
// ждёт посетителя, отдаёт одну страницу и начинает заново. Сюда идут только
// страницы для посетителей без входа (wordpress-worker.caddy), остальное —
// обычным режимом.
//
// Отдавать вторую страницу той же загрузкой нельзя: WordPress хранит состояние
// запроса в статических переменных функций и подключает шаблоны через
// require_once. Вернуть их к исходному PHP не даёт: лента RSS во второй раз
// пустая, шапка классической темы не печатается.
//
// SITE — каталог сайта.

function wsos_again(): void
{
    // Настройки изменились после загрузки: этот поток их не видит. Тот же
    // адрес ещё раз — попадёт в свежий поток.
    http_response_code(307);
    header('Cache-Control: no-store');
    // «//» и «/\» в начале браузер читает как чужой сайт.
    header('Location: ' . (preg_match('#^/(?![/\\\\])#', $_SERVER['REQUEST_URI']) ? $_SERVER['REQUEST_URI'] : '/'));
}

ignore_user_abort(true);
$site = rtrim(getenv('SITE') ?: '/app/wordpress', '/');
// Загрузка не видит ни одного посетителя: адрес и схему задаёт сам сайт.
$_GET = $_POST = $_COOKIE = $_REQUEST = $_FILES = [];
$_SERVER = ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/', 'QUERY_STRING' => '', 'SERVER_PROTOCOL' => 'HTTP/1.1',
    'HTTP_HOST' => 'localhost', 'SERVER_NAME' => 'localhost', 'SERVER_PORT' => '80', 'REMOTE_ADDR' => '127.0.0.1',
    'SERVER_SOFTWARE' => 'FrankenPHP', 'DOCUMENT_ROOT' => $site, 'SCRIPT_NAME' => '/index.php', 'PHP_SELF' => '/index.php',
    'SCRIPT_FILENAME' => "$site/index.php", 'REQUEST_TIME' => time(), 'REQUEST_TIME_FLOAT' => microtime(true)];
define('WSOS_WORKER', true);
define('WP_USE_THEMES', true);
$wp_filter = [
    'muplugins_loaded' => [0 => [['accepted_args' => 0, 'function' => static function (): void {
        if (parse_url((string) get_option('home'), PHP_URL_SCHEME) === 'https') {
            $_SERVER['HTTPS'] = 'on';
            $_SERVER['SERVER_PORT'] = '443';
        }
    }]]],
    // Сайт ещё не установлен: загрузка уходит на установщик. Поток ждёт
    // посетителя, отправляет его туда и начинает сначала.
    'wp_redirect' => [0 => [['accepted_args' => 1, 'function' => static function ($to) {
        if (!did_action('wp_loaded')) {
            frankenphp_handle_request(static function () use ($to): void {
                wp_cache_flush();
                if (is_blog_installed()) {
                    wsos_again();
                    return;
                }
                http_response_code(302);
                header('Cache-Control: no-store');
                header('Location: ' . (parse_url($to, PHP_URL_PATH) ?: '/wp-admin/install.php'));
            });
            exit(0);
        }
        return $to;
    }]]],
    // База не отвечает: 503 одному посетителю и новая попытка.
    'wp_die_handler' => [0 => [['accepted_args' => 1, 'function' => static function ($handler) {
        if (!did_action('wp_loaded')) {
            frankenphp_handle_request(static function (): void {
                http_response_code(503);
                header('Cache-Control: no-store');
                header('Retry-After: 5');
                echo 'WordPress is not ready';
            });
            exit(0);
        }
        return $handler;
    }]]],
];
chdir($site);
require $site . '/wp-load.php';
$generation = (string) get_option('wsos_generation', '');

frankenphp_handle_request(static function () use ($site, $generation): void {
    $_SERVER['DOCUMENT_ROOT'] = $site;
    $_SERVER['SCRIPT_NAME'] = $_SERVER['PHP_SELF'] = '/index.php';
    $_SERVER['SCRIPT_FILENAME'] = "$site/index.php";
    unset($_SERVER['PATH_INFO']);
    if (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https') {
        $_SERVER['HTTPS'] = 'on';
    }
    $GLOBALS['timestart'] = microtime(true);
    // Ответы базы, которые запомнила загрузка, могли устареть.
    wp_cache_flush_runtime();
    if ((string) get_option('wsos_generation', '') !== $generation) {
        wsos_again();
        return;
    }
    wp_fix_server_vars();
    wp_magic_quotes();
    // Шаблоны темы рассчитаны на глобальную область.
    foreach (array_keys($GLOBALS) as $name) {
        if ($name !== 'this' && preg_match('/^[A-Za-z]\w*$/', $name)) {
            global $$name;
        }
    }
    $wp_did_header = true;
    wp();
    require ABSPATH . WPINC . '/template-loader.php';
});
