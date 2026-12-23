<?php
header('Content-Type: text/plain; charset=utf-8');
echo parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH) === '/healthz' ? "ok\n" : "It works\n";
