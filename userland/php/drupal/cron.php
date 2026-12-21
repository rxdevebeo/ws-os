<?php
// Cron Drupal заданием `schedule`, без запроса к самому себе.
use Drupal\Core\DrupalKernel;
use Symfony\Component\HttpFoundation\Request;

if (!is_file('/data/drupal/installed')) {
    exit(0); // ещё ставится
}
$root = dirname(__DIR__);
chdir($root);
$loader = require $root . '/autoload.php';
$host = explode(',', getenv('DRUPAL_HOSTS') ?: 'localhost')[0];
$request = Request::create("https://$host/");
$kernel = DrupalKernel::createFromRequest($request, $loader, 'prod');
$kernel->boot();
$kernel->preHandle($request);
$done = Drupal::service('cron')->run();
echo $done ? "drupal: cron done\n" : "drupal: cron is already running\n";
exit($done ? 0 : 1);
