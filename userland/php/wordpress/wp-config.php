<?php
// WordPress на WS-OS: код неизменяем, база SQLite и загрузки —
// в /data. Ключи и адрес сайта — из окружения программы.
define('DB_DIR', getenv('WP_DATA') ?: '/data');
define('DB_FILE', 'wordpress.sqlite');
define('DB_NAME', 'wordpress');
define('DB_USER', '');
define('DB_PASSWORD', '');
define('DB_HOST', '');
define('DB_CHARSET', 'utf8mb4');
define('DB_COLLATE', '');

// Обновление и правка кода из админки: в образе /app не меняется.
define('DISALLOW_FILE_MODS', true);
define('AUTOMATIC_UPDATER_DISABLED', true);
// Вместо запроса к самому себе — задание `schedule` (wp-cron.php).
define('DISABLE_WP_CRON', true);

// wp-content/uploads — ссылка сюда (tools/php/wordpress.sh).
if (!is_dir(DB_DIR . '/uploads')) {
    @mkdir(DB_DIR . '/uploads', 0755);
}

// Ключи подписи cookie: одни на все экземпляры, переживают перезапуск.
(function () {
    $file = DB_DIR . '/wp-keys.json';
    $h = fopen($file, 'c+');
    flock($h, LOCK_EX);
    $keys = json_decode((string) stream_get_contents($h), true);
    if (!is_array($keys)) {
        $keys = [];
        foreach (['AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT'] as $k) {
            $keys[$k] = bin2hex(random_bytes(32));
        }
        fwrite($h, json_encode($keys));
        fflush($h);
    }
    fclose($h);
    foreach ($keys as $k => $v) {
        define($k, $v);
    }
})();

$table_prefix = 'wp_';
define('WP_DEBUG', false);

// TLS снимает WS-OS: схему сообщает входная точка.
if (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https') {
    $_SERVER['HTTPS'] = 'on';
}
if ($url = getenv('WP_URL')) {
    define('WP_HOME', $url);
    define('WP_SITEURL', $url);
}
if (!defined('ABSPATH')) {
    define('ABSPATH', __DIR__ . '/');
}
require_once ABSPATH . 'wp-settings.php';
