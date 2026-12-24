<?php
// Маршрутизатор `php -S` для BookStack (tools/php/bookstack.sh); корень сайта —
// public.
require __DIR__ . '/.wsos/env.php';
$root = __DIR__ . '/public';
$scripts = [];
$deny = '#^/web\.config$#';
$uploads = '/data/bookstack/public/';
return require __DIR__ . '/.wsos/front.php';
