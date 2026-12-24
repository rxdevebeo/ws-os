<?php
// Written by wsos init. "php -S" asks this file about every request.
$path = rawurldecode(strtok($_SERVER['REQUEST_URI'], '?') ?: '/');
// Files of the web only: no wsos.toml, no composer.lock, no dump of the database.
$web = '#\.(?:avif|css|eot|gif|html?|ico|jpe?g|js|json|map|mjs|mp3|mp4|ogg|otf|pdf|png|svg|ttf|txt|wasm|webm|webmanifest|webp|woff2?|xml|xsl)$#i';
$closed = '#\0|/\.(?!well-known/)|^/wsos-|^/(?:vendor|node_modules)(?:/|$)|/(?:auth|composer|package|package-lock|tsconfig)\.json(?:/|$)#i';
$gone = function () {
    http_response_code(404);
    return true;
};
if (str_contains($path, '//') || preg_match($closed, $path) || str_starts_with($path, '/wp-config')) {
    return $gone();
}
// Uploads live on the volume (wp-content/mu-plugins/wsos.php). They are files, never code.
if (str_starts_with($path, '/wp-content/uploads/')) {
    foreach (['/data/uploads' . substr($path, 19), __DIR__ . $path] as $file) {
        $real = realpath($file);
        if ($real && is_file($real) && preg_match('#^(/data|' . preg_quote(__DIR__ . '/wp-content', '#') . ')/uploads/#', $real)) {
            $types = ['jpg' => 'image/jpeg', 'jpeg' => 'image/jpeg', 'png' => 'image/png', 'gif' => 'image/gif', 'webp' => 'image/webp',
                'avif' => 'image/avif', 'ico' => 'image/x-icon', 'pdf' => 'application/pdf', 'mp3' => 'audio/mpeg', 'mp4' => 'video/mp4',
                'webm' => 'video/webm', 'css' => 'text/css', 'txt' => 'text/plain; charset=utf-8'];
            $type = $types[strtolower(pathinfo($real, PATHINFO_EXTENSION))] ?? null;
            header('Content-Type: ' . ($type ?? 'application/octet-stream'));
            header('X-Content-Type-Options: nosniff');
            header('Accept-Ranges: bytes');
            header('Last-Modified: ' . gmdate('D, d M Y H:i:s', filemtime($real)) . ' GMT');
            $type ?? header('Content-Disposition: attachment');
            $size = filesize($real);
            [$from, $to] = [0, $size - 1];
            if ($size && preg_match('/^bytes=(\d*)-(\d*)$/', $_SERVER['HTTP_RANGE'] ?? '', $m) && $m[1] . $m[2] !== '') {
                $from = $m[1] === '' ? max(0, $size - (int) $m[2]) : (int) $m[1];
                $to = $m[1] === '' || $m[2] === '' ? $size - 1 : min((int) $m[2], $size - 1);
                if ($from > $to) {
                    http_response_code(416);
                    header("Content-Range: bytes */$size");
                    return true;
                }
                http_response_code(206);
                header("Content-Range: bytes $from-$to/$size");
            }
            header('Content-Length: ' . ($to - $from + 1));
            if ($_SERVER['REQUEST_METHOD'] !== 'HEAD' && $size) {
                $in = fopen($real, 'rb');
                fseek($in, $from);
                for ($left = $to - $from + 1; $left > 0 && !connection_aborted(); $left -= strlen($part)) {
                    if (($part = fread($in, min($left, 65536))) === false || $part === '') {
                        break;
                    }
                    echo $part;
                    flush();
                }
            }
            return true;
        }
    }
    return $gone();
}
if (is_dir(__DIR__ . $path)) {
    if (!str_ends_with($path, '/')) {
        header("Location: $path/", true, 301);
        return true;
    }
    $path .= 'index.php';
}
$script = str_ends_with(strtolower($path), '.php') ? $path : null;
if (!$script && is_file(__DIR__ . $path)) {
    return preg_match($web, $path) ? false : $gone();
}
if (!$script || !is_file(__DIR__ . $script)) {
    $script = '/index.php';
}
require __DIR__ . '/wsos-visitor.php';
require __DIR__ . '/wsos-wordpress.php';
$_SERVER['SCRIPT_NAME'] = $_SERVER['PHP_SELF'] = $script;
$_SERVER['SCRIPT_FILENAME'] = __DIR__ . $script;
unset($_SERVER['PATH_INFO']);
chdir(dirname(__DIR__ . $script));
require __DIR__ . $script;
