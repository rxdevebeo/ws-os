<?php
// Задание перед стартом Drupal: каталог сайта (/data/drupal, ссылка
// sites/default) и установка при первом запуске. Мастер установки в браузере
// не нужен и чужому не достанется.
//   DRUPAL_DB_HOST, DRUPAL_DB_NAME, DRUPAL_DB_USER, DRUPAL_DB_PASSWORD —
//       MariaDB; без DRUPAL_DB_HOST — SQLite в /data/drupal/site.sqlite
//   DRUPAL_ADMIN_PASSWORD  пароль admin; DRUPAL_ADMIN_MAIL, DRUPAL_SITE_NAME
//   DRUPAL_HOSTS  имена сайта через запятую (trusted_host_patterns)
//   DRUPAL_PROFILE  рецепт (путь с «/», по умолчанию recipes/wsos)
//                   или профиль установки, например minimal
$root = dirname(__DIR__);
$site = '/data/drupal';
chdir($root);
$env = fn(string $name, string $default = ''): string => getenv($name) ?: $default;

foreach (['', '/files', '/config', '/private'] as $dir) {
    is_dir($site . $dir) || mkdir($site . $dir, 0755, true) || exit(1);
}
foreach (['default.settings.php', 'default.services.yml'] as $name) {
    copy("$root/.wsos/site/$name", "$site/$name") || exit(1);
}
if (!is_file("$site/salt")) {
    file_put_contents("$site/salt.new", bin2hex(random_bytes(32)));
    rename("$site/salt.new", "$site/salt");
}

// settings.php целиком наш и пишется заново: адрес базы и имена — из окружения.
if ($env('DRUPAL_DB_HOST') !== '') {
    $database = [
        'driver' => 'mysql', 'namespace' => 'Drupal\\mysql\\Driver\\Database\\mysql', 'autoload' => 'core/modules/mysql/src/Driver/Database/mysql/',
        'host' => $env('DRUPAL_DB_HOST'), 'port' => $env('DRUPAL_DB_PORT', '3306'), 'database' => $env('DRUPAL_DB_NAME', 'drupal'),
        'username' => $env('DRUPAL_DB_USER', 'drupal'), 'prefix' => '', 'collation' => 'utf8mb4_general_ci',
        'init_commands' => ['isolation_level' => 'SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED'],
    ];
} else {
    $database = [
        'driver' => 'sqlite', 'namespace' => 'Drupal\\sqlite\\Driver\\Database\\sqlite', 'autoload' => 'core/modules/sqlite/src/Driver/Database/sqlite/',
        'database' => "$site/site.sqlite", 'prefix' => '',
    ];
}
$hosts = array_map(fn($h) => '^' . preg_quote(trim($h)) . '$', array_filter(explode(',', $env('DRUPAL_HOSTS'))));
$settings = "<?php\n// Пишет .wsos/setup.php при каждом старте; своё — в settings.local.php.\n"
    . '$databases[\'default\'][\'default\'] = ' . var_export($database, true) . ";\n"
    . "\$databases['default']['default']['password'] = (string) getenv('DRUPAL_DB_PASSWORD');\n"
    . "\$settings['hash_salt'] = file_get_contents('$site/salt');\n"
    . "\$settings['config_sync_directory'] = '$site/config';\n"
    . "\$settings['file_private_path'] = '$site/private';\n"
    . "\$settings['trusted_host_patterns'] = " . var_export($hosts, true) . ";\n"
    // Собранные шаблоны — код: в /tmp они не переживают выпуск.
    . "\$settings['php_storage']['default'] = ['class' => 'Drupal\\Component\\PhpStorage\\FileStorage', 'directory' => '/tmp/drupal-php'];\n"
    . "\$settings['php_storage']['twig'] = \$settings['php_storage']['default'];\n"
    . "\$settings['skip_permissions_hardening'] = TRUE;\n"
    . "\$settings['update_free_access'] = FALSE;\n"
    . "\$settings['reverse_proxy'] = TRUE;\n\$settings['reverse_proxy_addresses'] = ['127.0.0.1'];\n"
    // Cron — задание (cron.php), а не довесок к чужому запросу.
    . "\$config['automated_cron.settings']['interval'] = 0;\n"
    . "\$settings['container_yamls'][] = DRUPAL_ROOT . '/sites/default/services.yml';\n"
    . "if (is_file('$site/settings.local.php')) { include '$site/settings.local.php'; }\n";
is_file("$site/services.yml") || copy("$site/default.services.yml", "$site/services.yml");
file_put_contents("$site/settings.php.new", $settings);
rename("$site/settings.php.new", "$site/settings.php");

if (is_file("$site/installed")) {
    echo "drupal: site is installed\n";
    exit(0);
}
$password = $env('DRUPAL_ADMIN_PASSWORD');
if ($password === '') {
    fwrite(STDERR, "drupal: no DRUPAL_ADMIN_PASSWORD, the site is not installed\n");
    exit(1);
}
// Следы прерванной установки мешают новой.
require __DIR__ . '/install.php';
$empty = $database['driver'] === 'mysql'
    ? wsos_fresh_database("$site/installing", $database['host'], $database['port'], $database['database'], $database['username'], $env('DRUPAL_DB_PASSWORD'))
    : wsos_fresh_file("$site/installing", "$site/site.sqlite");
if (!$empty) {
    fwrite(STDERR, "drupal: the database is not empty, the site is not installed; for a restored site create $site/installed\n");
    exit(1);
}
$loader = require $root . '/autoload.php';
$mail = $env('DRUPAL_ADMIN_MAIL', 'admin@example.com');
require_once 'core/includes/install.core.inc';
$what = $env('DRUPAL_PROFILE', 'recipes/wsos');
$start = microtime(true);
install_drupal($loader, [
    'interactive' => false,
    'site_path' => 'sites/default',
    'parameters' => (str_contains($what, '/') ? ['profile' => '', 'recipe' => $what] : ['profile' => $what]) + ['langcode' => 'en'],
    'forms' => ['install_configure_form' => [
        'site_name' => $env('DRUPAL_SITE_NAME', 'Drupal'),
        'site_mail' => $mail,
        'account' => ['name' => 'admin', 'mail' => $mail, 'pass' => ['pass1' => $password, 'pass2' => $password]],
        'enable_update_status_module' => null,
        'enable_update_status_emails' => null,
    ]],
]);
file_put_contents("$site/installed", Drupal::VERSION . "\n");
@unlink("$site/installing");
printf("drupal: installed %s in %.1f s\n", Drupal::VERSION, microtime(true) - $start);
