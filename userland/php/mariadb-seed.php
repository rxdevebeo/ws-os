<?php
// Каталог данных MariaDB при первом старте, как userland/js/mariadb-seed.js, —
// для образа с PHP без Bun. Копия — под другим именем и переименованием.
$dir = getenv('MYSQL_DIR') ?: '/data/mysql';
if (is_dir($dir)) {
    exit(0);
}
$seed = '/app/mysql-seed';
$copy = function (string $from, string $to) use (&$copy): void {
    is_dir($to) || mkdir($to, 0755, true) || exit(1);
    foreach (array_diff(scandir($from), ['.', '..']) as $name) {
        if (is_dir("$from/$name")) {
            $copy("$from/$name", "$to/$name");
        } else {
            copy("$from/$name", "$to/$name") || exit(1);
        }
    }
};
$copy($seed, "$dir.new");
rename("$dir.new", $dir) || exit(1);
echo "mariadb-seed: data directory created\n";
