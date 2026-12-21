<?php
// Окружение BookStack на WS-OS: то, что не задано в манифесте. Подключается
// маршрутизатором и заданиями до загрузки Laravel. Вернёт каталог данных.
$data = '/data/bookstack';
$key = @file_get_contents("$data/app.key");
$defaults = [
    'APP_KEY' => $key === false ? '' : $key,
    'APP_PROXIES' => '127.0.0.1',           // входная точка WS-OS
    'DB_HOST' => '127.0.0.1',
    'DB_DATABASE' => 'bookstack',
    'DB_USERNAME' => 'bookstack',
    'SESSION_DRIVER' => 'database',         // сессии переживают перезапуск и общие у экземпляров
    'CACHE_DRIVER' => 'database',
    'LOG_CHANNEL' => 'errorlog',            // в лог программы
    'STORAGE_TYPE' => 'local_secure',       // картинки — через проверку прав
];
foreach ($defaults as $name => $value) {
    if (getenv($name) === false) {
        putenv("$name=$value");
    }
}
// Собранные шаблоны — код: их место в /tmp, а не на томе (setup.php).
is_dir('/tmp/bookstack-views') || @mkdir('/tmp/bookstack-views', 0755);
return $data;
