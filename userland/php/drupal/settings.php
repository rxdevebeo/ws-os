<?php
// Настройки Drupal. Файл — в выпуске, а не в /data: его выполняет каждый
// запрос, и код, вписанный сюда через взломанный сайт, пережил бы и
// перезагрузку, и новый выпуск. Из /data берутся только данные:
// /data/drupal/site.json, который задание setup.php пишет при каждом старте.
// Своё — рядом, в sites/default/settings.local.php, до сборки выпуска.
$site = '/data/drupal';
$own = json_decode((string) @file_get_contents("$site/site.json"), true) ?: [];
$databases['default']['default'] = isset($own['host']) ? [
    'driver' => 'mysql', 'namespace' => 'Drupal\\mysql\\Driver\\Database\\mysql', 'autoload' => 'core/modules/mysql/src/Driver/Database/mysql/',
    'host' => (string) $own['host'], 'port' => (string) $own['port'], 'database' => (string) $own['database'],
    'username' => (string) $own['username'], 'password' => (string) getenv('DRUPAL_DB_PASSWORD'),
    'prefix' => '', 'collation' => 'utf8mb4_general_ci',
    'init_commands' => ['isolation_level' => 'SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED'],
] : [
    'driver' => 'sqlite', 'namespace' => 'Drupal\\sqlite\\Driver\\Database\\sqlite', 'autoload' => 'core/modules/sqlite/src/Driver/Database/sqlite/',
    'database' => "$site/site.sqlite", 'prefix' => '',
];
$settings['hash_salt'] = (string) @file_get_contents("$site/salt");
$settings['config_sync_directory'] = "$site/config";
$settings['file_private_path'] = "$site/private";
$settings['trusted_host_patterns'] = array_map(fn($h) => '^' . preg_quote((string) $h) . '$', $own['hosts'] ?? []);
// Собранные шаблоны — код: в /tmp они не переживают перезагрузку.
$settings['php_storage']['default'] = ['class' => 'Drupal\\Component\\PhpStorage\\FileStorage', 'directory' => '/tmp/drupal-php'];
$settings['php_storage']['twig'] = $settings['php_storage']['default'];
$settings['skip_permissions_hardening'] = true;
$settings['update_free_access'] = false;
$settings['reverse_proxy'] = true;
$settings['reverse_proxy_addresses'] = ['127.0.0.1'];
// Cron — задание (cron.php), а не довесок к чужому запросу.
$config['automated_cron.settings']['interval'] = 0;
$settings['container_yamls'][] = __DIR__ . '/services.yml';
if (is_file(__DIR__ . '/settings.local.php')) {
    include __DIR__ . '/settings.local.php';
}
unset($site, $own);
