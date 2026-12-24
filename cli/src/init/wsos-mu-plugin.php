<?php
// Written by wsos init.
defined('ABSPATH') || exit;
// Uploads go to the volume, their addresses stay the same.
add_filter('upload_dir', function ($dir) {
    $dir['basedir'] = '/data/uploads';
    $dir['path'] = '/data/uploads' . $dir['subdir'];
    return $dir;
});
// The site does not call itself over the network: WS-OS takes such a connection,
// which wsos.toml does not allow, for a sign of a break-in.
add_filter('pre_http_request', function ($answer, $args, $url) {
    return strcasecmp((string) parse_url($url, PHP_URL_HOST), (string) parse_url(home_url(), PHP_URL_HOST)) === 0
        ? new WP_Error('http_request_failed', 'No requests to the site itself.')
        : $answer;
}, 10, 3);
