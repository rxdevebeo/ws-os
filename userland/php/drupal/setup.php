<?php
// Задание перед стартом Drupal: каталог данных (/data/drupal, туда ведёт ссылка
// sites/default/files) и установка при первом запуске. Мастер установки в браузере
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
if (!is_file("$site/salt")) {
    file_put_contents("$site/salt.new", bin2hex(random_bytes(32)));
    rename("$site/salt.new", "$site/salt");
}

// Адрес базы и имена — из окружения: их читает sites/default/settings.php,
// который лежит в выпуске.
$own = ['hosts' => array_values(array_filter(array_map('trim', explode(',', $env('DRUPAL_HOSTS')))))];
if ($env('DRUPAL_DB_HOST') !== '') {
    $own += ['host' => $env('DRUPAL_DB_HOST'), 'port' => $env('DRUPAL_DB_PORT', '3306'),
        'database' => $env('DRUPAL_DB_NAME', 'drupal'), 'username' => $env('DRUPAL_DB_USER', 'drupal')];
}
file_put_contents("$site/site.json.new", json_encode($own, JSON_THROW_ON_ERROR)) || exit(1);
rename("$site/site.json.new", "$site/site.json") || exit(1);
$own['hosts'] || print("drupal: WARNING: DRUPAL_HOSTS is empty: the site answers to any host name\n");

// Прежние выпуски держали настройки в /data. Код оттуда больше не выполняется.
foreach (['settings.php', 'default.settings.php', 'default.services.yml'] as $name) {
    @unlink("$site/$name");
}
foreach (['settings.local.php', 'services.yml'] as $name) {
    if (is_file("$site/$name") && @sha1_file("$site/$name") !== sha1_file("$root/sites/default/default.services.yml")) {
        echo "drupal: WARNING: $site/$name is not used any more: put it into sites/default of the release\n";
    }
}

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
$empty = isset($own['host'])
    ? wsos_fresh_database("$site/installing", $own['host'], $own['port'], $own['database'], $own['username'], $env('DRUPAL_DB_PASSWORD'))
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
