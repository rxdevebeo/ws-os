<?php
// Задание перед стартом (manifests/frankenphp.toml): каталоги хранилища, файл
// базы и миграции. Повторный запуск ничего не портит.
$storage = getenv('LARAVEL_STORAGE_PATH');
foreach (['app', 'logs', 'framework/cache/data', 'framework/sessions', 'framework/views'] as $d) {
    is_dir("$storage/$d") || mkdir("$storage/$d", 0755, true);
}
touch(getenv('DB_DATABASE'));
$_SERVER['argv'] = ['artisan', 'migrate', '--force'];
$_SERVER['argc'] = 3;
require __DIR__.'/artisan';
