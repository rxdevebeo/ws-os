<?php
// Written by wsos init: the address the visitor sees and the visitor's own.
// HTTPS ends at the gateway of WS-OS, which writes these headers itself.
if (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https') {
    $_SERVER['HTTPS'] = 'on';
}
$_SERVER['SERVER_PORT'] = preg_match('/:(\d+)$/', $_SERVER['HTTP_HOST'] ?? '', $wsos)
    ? $wsos[1] : (isset($_SERVER['HTTPS']) ? '443' : '80');
$wsos = trim(strrchr(',' . ($_SERVER['HTTP_X_FORWARDED_FOR'] ?? ''), ',') ?: '', ', ');
if (filter_var($wsos, FILTER_VALIDATE_IP)) {
    $_SERVER['REMOTE_ADDR'] = $wsos;
}
unset($wsos);
