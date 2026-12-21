<?php
// artisan BookStack заданием с консоли (`ssh HOST run …`).
//   command = ["/bin/php", "/app/bookstack/.wsos/artisan.php", "КОМАНДА", …]
require __DIR__ . '/env.php';
chdir(dirname(__DIR__));
require dirname(__DIR__) . '/artisan';
