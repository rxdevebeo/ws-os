<?php
header('Content-Type: text/plain; charset=utf-8');
try {
    $password = trim(file_get_contents('/run/secrets/db_password'));
    $db = new PDO('mysql:host=127.0.0.1;dbname=app;charset=utf8mb4', 'app', $password);
    if (parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH) === '/healthz') {
        $db->query('SELECT 1');
        exit("ok\n");
    }
    $db->exec('CREATE TABLE IF NOT EXISTS visits (id BIGINT AUTO_INCREMENT PRIMARY KEY, at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)');
    $db->exec('INSERT INTO visits () VALUES ()');
    echo 'It works. Visits: ', $db->query('SELECT count(*) FROM visits')->fetchColumn(), "\n";
} catch (PDOException $e) {
    error_log($e->getMessage());
    http_response_code(503);
    echo "the database does not answer\n";
}
