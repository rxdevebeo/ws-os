<?php
// Written by wsos init, runs before wp-config.php: what is set here wins over it.
set_error_handler(fn($n, $text) => str_starts_with($text, 'Constant ') && str_ends_with($text, ' already defined'), E_WARNING);
(function () {
    $secret = fn($name) => trim((string) @file_get_contents("/run/secrets/$name"));
    if ($password = $secret('db_password')) {
        define('DB_HOST', '127.0.0.1:3306');
        define('DB_NAME', 'app');
        define('DB_USER', 'app');
        define('DB_PASSWORD', $password);
    }
    // Keys of the login cookies: the same for every process and release.
    if ($salt = $secret('wp_salt')) {
        foreach (['AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT'] as $name) {
            define($name, hash_hmac('sha256', $name, $salt));
        }
    }
    // The code is a release: updates and plugins come with the next one.
    define('DISALLOW_FILE_MODS', true);
    define('AUTOMATIC_UPDATER_DISABLED', true);
    // The job cron of wsos.toml does it.
    define('DISABLE_WP_CRON', true);
    define('WP_DEBUG', false);
    if ($hosts = array_filter(explode(' ', getenv('SITE_HOSTS') ?: ''))) {
        $asked = $_SERVER['HTTP_HOST'] ?? '';
        $known = in_array(preg_replace('/:\d+$/', '', $asked), [...$hosts, '127.0.0.1', 'localhost'], true);
        define('WP_HOME', 'https://' . ($known ? $asked : $hosts[0]));
        define('WP_SITEURL', WP_HOME);
    }
})();
