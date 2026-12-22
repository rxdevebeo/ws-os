<?php
// Проверочный плагин (tools/frankenphp/worker.py): пачкает всё, что поток
// worker обязан вернуть к исходному, и сообщает, что застал.
final class WsosProbe
{
    public static string $static = '';
    public static ?WsosProbe $one = null;
    private array $private = [];

    public function mark(string $by): void
    {
        $this->private[] = $by;
    }

    public function seen(): string
    {
        return implode('', $this->private);
    }
}
WsosProbe::$one = new WsosProbe();
$GLOBALS['probe_bag'] = new stdClass();
$GLOBALS['probe_text'] = '';

function probe_page(): int
{
    static $n = 0;
    return ++$n;
}

add_action('send_headers', static function (): void {
    $left = $GLOBALS['probe_text'] . WsosProbe::$static . WsosProbe::$one->seen()
        . ($GLOBALS['probe_new'] ?? '') . implode('', get_object_vars($GLOBALS['probe_bag']))
        . (has_action('wp_footer', 'probe_page') ? 'hook' : '');
    header('X-Probe-Mode: ' . (defined('WSOS_WORKER') ? 'worker' : 'classic'));
    header('X-Probe-Page: ' . probe_page());
    header('X-Probe-Left: ' . ($left === '' ? 'clean' : rawurlencode($left)));
    $by = 'left-' . ($_GET['s'] ?? 'nobody');
    $GLOBALS['probe_text'] = $GLOBALS['probe_new'] = WsosProbe::$static = $by;
    WsosProbe::$one->mark($by);
    $GLOBALS['probe_bag']->{'by'} = $by;
    add_action('wp_footer', 'probe_page');
});
