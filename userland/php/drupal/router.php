<?php
// Маршрутизатор `php -S` для Drupal (tools/php/drupal.sh).
$root = __DIR__;
$uploads = '/data/drupal/files/';
$scripts = ['/update.php', '/core/install.php', '/core/authorize.php'];
// Закрытое в .htaccess самой Drupal и каталог сайта, кроме files.
$deny = '#\.(engine|inc|install|make|module|profile|po|sh|sql|sqlite|theme|twig|yml|lock)$'
    . '|^/(vendor|recipes)/|^/(composer|package)[^/]*$'
    . '|^/sites/[^/]+/(?!files/)|^/sites/[^/]+/files/(config_|php/|private/)#i';
return require __DIR__ . '/.wsos/front.php';
