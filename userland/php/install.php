<?php
// Общее для первой установки готовых систем (drupal/setup.php,
// bookstack/setup.php). Таблицы в MariaDB создаются без транзакции: установка,
// прерванная сбросом, не продолжится. Метка $mark стоит до первой таблицы, и по
// ней следующий запуск очищает базу, начатую этой установкой, — и только её.

/** Готовит базу; true — она пуста, false — в ней уже есть чужие таблицы. */
function wsos_fresh_database(string $mark, string $host, string $port, string $name, string $user, string $password): bool
{
    $db = new PDO("mysql:host=$host;port=$port;dbname=$name", $user, $password);
    $tables = $db->query('SHOW TABLES')->fetchAll(PDO::FETCH_COLUMN);
    if (is_file($mark)) {
        $db->exec('SET FOREIGN_KEY_CHECKS = 0');
        foreach ($tables as $table) {
            $db->exec('DROP TABLE `' . str_replace('`', '``', $table) . '`');
        }
        echo "install: the previous installation was interrupted, starting over\n";
        return true;
    }
    if ($tables !== []) {
        return false;
    }
    wsos_mark($mark);
    return true;
}

/** То же для базы SQLite в файле $path. */
function wsos_fresh_file(string $mark, string $path): bool
{
    if (is_file($mark)) {
        array_map('unlink', glob("$path*"));
        echo "install: the previous installation was interrupted, starting over\n";
        return true;
    }
    if (is_file($path)) {
        return false;
    }
    wsos_mark($mark);
    return true;
}

/** Метка должна лечь на диск раньше таблиц. */
function wsos_mark(string $mark): void
{
    $file = fopen($mark, 'w');
    if (!$file || !fsync($file)) {
        throw new RuntimeException("cannot write $mark");
    }
}
