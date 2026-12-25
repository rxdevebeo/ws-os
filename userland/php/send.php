<?php
// Файлы сайта отдаёт входная точка (`root` в манифесте), и `php -S` их не
// отдаёт: сбой интерпретатора не должен превращаться в показ исходника. Здесь —
// только то, что загрузили посетители: оно в /data, и входная точка его не видит.
//   $file   что просят      $uploads  каталог загрузок, с «/» в конце
// Файл не из загрузок и файл PHP — 404. Подключается из маршрутизатора.
function wsos_send(string $file, string $uploads): bool
{
    $real = realpath($file);
    if ($real === false || !str_starts_with($real, $uploads) || !is_file($real) || preg_match('#\.(php\d?|phtml|phar|inc)$#isD', $real)) {
        http_response_code(404);
        return true;
    }
    $types = [
        'avif' => 'image/avif', 'gif' => 'image/gif', 'ico' => 'image/x-icon', 'jpeg' => 'image/jpeg', 'jpg' => 'image/jpeg',
        'png' => 'image/png', 'svg' => 'image/svg+xml', 'webp' => 'image/webp', 'css' => 'text/css; charset=utf-8',
        'js' => 'text/javascript; charset=utf-8', 'json' => 'application/json', 'txt' => 'text/plain; charset=utf-8',
        'csv' => 'text/csv; charset=utf-8', 'pdf' => 'application/pdf', 'zip' => 'application/zip', 'mp3' => 'audio/mpeg',
        'ogg' => 'audio/ogg', 'mp4' => 'video/mp4', 'webm' => 'video/webm', 'woff' => 'font/woff', 'woff2' => 'font/woff2',
    ];
    $tag = sprintf('"%x-%x"', filemtime($real), filesize($real));
    header("ETag: $tag");
    header('X-Content-Type-Options: nosniff');
    // SVG — документ со своими скриптами: открытый по ссылке, он работал бы от
    // имени сайта. На картинки в страницах запрет не действует, а просмотрщик
    // PDF в песочнице не открывается.
    if (!preg_match('#\\.pdf$#iD', $real)) {
        header("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src data:; media-src 'self'; sandbox");
    }
    if (($_SERVER['HTTP_IF_NONE_MATCH'] ?? '') === $tag) {
        http_response_code(304);
        return true;
    }
    header('Content-Type: ' . ($types[strtolower(pathinfo($real, PATHINFO_EXTENSION))] ?? 'application/octet-stream'));
    header('Content-Length: ' . filesize($real));
    while (ob_get_level()) {
        ob_end_clean();
    }
    if ($_SERVER['REQUEST_METHOD'] !== 'HEAD') {
        readfile($real);
    }
    return true;
}
