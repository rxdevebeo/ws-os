<?php
// Задание перед стартом BookStack: каталоги в /data/bookstack, ключ
// шифрования, миграции базы и первый администратор вместо стандартного
// admin@admin.com. Повторный запуск и новый выпуск — только новые миграции.
//   APP_URL          адрес сайта
//   DB_*             MariaDB; пользователю нужны права на таблицы своей базы
//   BOOKSTACK_ADMIN_MAIL, BOOKSTACK_ADMIN_PASSWORD   при первом запуске
$data = '/data/bookstack';
foreach (['public', 'files', 'images', 'storage/app', 'storage/fonts', 'storage/framework/cache/data', 'storage/framework/sessions',
          'storage/logs', 'storage/uploads'] as $dir) {
    is_dir("$data/$dir") || mkdir("$data/$dir", 0755, true) || exit(1);
}
foreach (['files', 'images'] as $dir) {
    is_link("$data/storage/uploads/$dir") || symlink("$data/$dir", "$data/storage/uploads/$dir");
}
is_link("$data/storage/framework/views") || symlink('/tmp/bookstack-views', "$data/storage/framework/views");
if (!is_file("$data/app.key")) {
    file_put_contents("$data/app.key.new", 'base64:' . base64_encode(random_bytes(32)));
    rename("$data/app.key.new", "$data/app.key");
}
require __DIR__ . '/env.php';

$root = dirname(__DIR__);
require "$root/vendor/autoload.php";
$app = require "$root/bootstrap/app.php";
$kernel = $app->make(Illuminate\Contracts\Console\Kernel::class);
$run = function (string $command, array $options = []) use ($kernel): string {
    try {
        $code = $kernel->call($command, $options);
    } catch (Throwable $e) { // обработчик Laravel завершил бы задание с кодом 0
        fwrite(STDERR, "bookstack: $command: {$e->getMessage()}\n");
        exit(1);
    }
    $output = trim($kernel->output());
    if ($code !== 0) {
        fwrite(STDERR, "bookstack: $command: $output\n");
        exit(1);
    }
    return $output;
};
if (!is_file("$data/installed")) {
    require __DIR__ . '/install.php';
    // База с таблицами, но без метки — перенесённая: её только мигрируют.
    wsos_fresh_database("$data/installing", getenv('DB_HOST'), getenv('DB_PORT') ?: '3306', getenv('DB_DATABASE'), getenv('DB_USERNAME'), getenv('DB_PASSWORD') ?: '');
}
$start = microtime(true);
$run('migrate', ['--force' => true]);
printf("bookstack: database is up to date in %.1f s\n", microtime(true) - $start);

if (!is_file("$data/installed")) {
    $password = getenv('BOOKSTACK_ADMIN_PASSWORD') ?: '';
    $mail = getenv('BOOKSTACK_ADMIN_MAIL') ?: '';
    if ($password === '' || $mail === '') {
        fwrite(STDERR, "bookstack: no BOOKSTACK_ADMIN_MAIL or BOOKSTACK_ADMIN_PASSWORD, the default administrator is not replaced\n");
        exit(1);
    }
    // Код 2: администратора уже заменили (прошлый запуск оборвался).
    try {
        $code = $kernel->call('bookstack:create-admin', ['--initial' => true, '--email' => $mail, '--name' => 'Admin', '--password' => $password]);
    } catch (Throwable $e) {
        fwrite(STDERR, "bookstack: administrator: {$e->getMessage()}\n");
        exit(1);
    }
    if ($code !== 0 && $code !== 2) {
        fwrite(STDERR, 'bookstack: administrator: ' . trim($kernel->output()) . "\n");
        exit(1);
    }
    file_put_contents("$data/installed", trim(file_get_contents("$root/version")) . "\n");
    @unlink("$data/installing");
    echo "bookstack: administrator $mail is set\n";
}
