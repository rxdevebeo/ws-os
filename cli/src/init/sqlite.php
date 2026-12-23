<?php
header('Content-Type: text/plain; charset=utf-8');
// /data is the volume: it survives restarts and releases.
$db = new PDO('sqlite:/data/app.db');
$db->exec('PRAGMA busy_timeout = 5000');
if (parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH) === '/healthz') {
    $db->query('SELECT 1');
    exit("ok\n");
}
$db->exec('CREATE TABLE IF NOT EXISTS visits (id INTEGER PRIMARY KEY, at TEXT DEFAULT CURRENT_TIMESTAMP)');
$db->exec('INSERT INTO visits DEFAULT VALUES');
echo 'It works. Visits: ', $db->query('SELECT count(*) FROM visits')->fetchColumn(), "\n";
