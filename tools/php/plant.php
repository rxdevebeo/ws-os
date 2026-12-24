<?php
// Только для проверки (tools/php/uploads.py): кладёт в загрузки WordPress то,
// что оставил бы взломщик с записью файлов, — PHP под разными именами.
$up = __DIR__ . '/wp-content/uploads';
// ?run=1 — дыра вида «include выбранного посетителем файла».
if (isset($_GET['run'])) {
    foreach (['x.php', 'x.phtml', 'evil/index.php'] as $name) { @include "$up/$name"; }
    exit('included');
}
is_dir("$up/evil") || mkdir("$up/evil", 0755, true);
foreach (['x.php', 'X.PHP', 'x.phtml', 'evil/index.php', "a\n.php", "evil/b\n.PHP"] as $name) {
    file_put_contents("$up/$name", '<?php echo "UPLOAD-", "RAN";') || exit("нет записи: $name");
}
file_put_contents("$up/evil/plain.txt", 'plain');
echo 'planted';
