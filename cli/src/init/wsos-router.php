<?php
// Written by wsos init. "php -S" asks this file about every request: files of
// public/ go out as they are, everything else goes to the framework.
$public = __DIR__ . '/public';
$path = rawurldecode(strtok($_SERVER['REQUEST_URI'], '?') ?: '/');
// No PHP file by its own address and nothing hidden (.htaccess) except /.well-known.
$closed = str_contains($path, "\0") || preg_match('#\.php(/|$)|/\.(?!well-known/)#i', $path);
if (!$closed && is_file($public . $path)) {
    return false;
}
require __DIR__ . '/wsos-visitor.php';
$_SERVER['SCRIPT_NAME'] = $_SERVER['PHP_SELF'] = '/index.php';
$_SERVER['SCRIPT_FILENAME'] = $public . '/index.php';
unset($_SERVER['PATH_INFO']);
require $public . '/index.php';
