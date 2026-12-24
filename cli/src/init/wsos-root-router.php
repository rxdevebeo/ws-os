<?php
// Written by wsos init. "php -S" asks this file about every request. The site is
// the root of the project, so only files of the web go out: no wsos.toml, no
// composer.lock, no dump of the database.
$path = preg_replace('#/+#', '/', rawurldecode(strtok($_SERVER['REQUEST_URI'], '?') ?: '/'));
$web = '#\.(?:avif|css|eot|gif|html?|ico|jpe?g|js|json|map|mjs|mp3|mp4|ogg|otf|pdf|png|svg|ttf|txt|wasm|webm|webmanifest|webp|woff2?|xml|xsl)$#i';
$closed = '#\0|/\.(?!well-known/)|^/wsos-|^/(?:vendor|node_modules)(?:/|$)|/(?:auth|composer|package|package-lock|tsconfig)\.json(?:/|$)#i';
// "php -S" also finds a file by the beginning of the path: /wsos.toml/x.
$file = rtrim($path, '/');
while ($file !== '' && !file_exists(__DIR__ . $file)) {
    $file = substr($file, 0, strrpos($file, '/'));
}
if (preg_match($closed, $path) || is_file(__DIR__ . $file) && !preg_match('#\.php$#i', $file) && !preg_match($web, $file)) {
    http_response_code(404);
    return true;
}
return false;
