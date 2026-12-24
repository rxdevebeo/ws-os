<?php
// Самопроверка PHP (tools/test-php.sh, tools/php-trace.sh): расширения, SQLite,
// файлы и блокировки, картинки, криптография, регулярные выражения с JIT,
// сеть. Печатает по строке на проверку; код 1 — есть ошибка.
// CHECK_DIR — каталог для файлов, CHECK_PORT — порт для своих соединений.
declare(strict_types=1);
$dir = getenv('CHECK_DIR') ?: sys_get_temp_dir();
$port = (int) (getenv('CHECK_PORT') ?: 3101);
$n = 0;
$bad = 0;
function check(string $name, callable $f): void
{
    global $n, $bad;
    try {
        $r = $f();
        if ($r === false) {
            throw new Exception('false');
        }
        $n++;
        echo "ok   $name", is_string($r) ? ": $r" : '', "\n";
    } catch (Throwable $e) {
        $bad++;
        echo "FAIL $name: ", get_class($e), ': ', $e->getMessage(), "\n";
    }
}
function same(mixed $a, mixed $b): void
{
    if ($a !== $b) {
        throw new Exception(var_export($a, true) . ' вместо ' . var_export($b, true));
    }
}

// Первой: после любого вывода сессию уже не открыть.
check('сессии', function () use ($dir) {
    // На WS-OS — каталог по умолчанию, на хосте его нет.
    if (!is_dir(ini_get('session.save_path'))) {
        ini_set('session.save_path', $dir);
    }
    ini_set('session.use_cookies', '0');
    session_cache_limiter('');
    session_id('abc123');
    same(session_start(), true);
    $_SESSION['x'] = 5;
    session_write_close();
    $_SESSION = [];
    session_start();
    same($_SESSION['x'], 5);
    session_destroy();
});
check('расширения', function () {
    $want = explode(' ', 'bcmath ctype curl dom exif fileinfo gd iconv intl mbstring mysqli mysqlnd openssl pdo_mysql pdo_pgsql pdo_sqlite phar posix session simplexml sockets sodium sqlite3 tokenizer xml xmlreader xmlwriter xsl zip');
    same(array_values(array_filter($want, fn($e) => !extension_loaded($e))), []);
    return count(get_loaded_extensions()) . ' загружено';
});
// Включён — мало: файлы, время которых он не принял, OPcache пропускает молча.
check('opcache', function () {
    if (!(opcache_get_status(false)['opcache_enabled'] ?? false)) {
        throw new Exception('выключен');
    }
    if (!opcache_is_script_cached(__FILE__)) {
        throw new Exception('включён, но файлы не кэширует');
    }
    // И с настройками по умолчанию: время файла выпуска — настоящее.
    if (filemtime(__FILE__) < 1000000000) {
        throw new Exception('у файла выпуска нет времени');
    }
    ini_set('opcache.validate_timestamps', '1');
    ini_set('opcache.file_update_protection', '2');
    $other = __DIR__ . '/mariadb-seed.php';
    if (is_file($other)) {
        opcache_compile_file($other);
        same(opcache_is_script_cached($other), true);
    }
    ini_set('opcache.validate_timestamps', '0');
    ini_set('opcache.file_update_protection', '0');
    return true;
});
// Записанный файл — не код: ни сам, ни по ссылке, ни через обёртку потока.
check('код только из выпуска', function () use ($dir) {
    if (!extension_loaded('wsos_code')) {
        throw new Exception('нет расширения wsos_code');
    }
    file_put_contents("$dir/planted.php", '<?php return "ran";');
    @symlink("$dir/planted.php", "$dir/planted.jpg");
    foreach (["$dir/planted.php", "$dir/planted.jpg", "/app/..$dir/planted.php", "file://$dir/planted.php",
              "php://filter/resource=$dir/planted.php"] as $f) {
        if (@include $f) {
            throw new Exception("выполнен $f");
        }
    }
    try {
        require "$dir/planted.php";
        throw new Exception('require не отказал');
    } catch (Error $e) {
        same(str_contains($e->getMessage(), 'outside the release'), true);
    }
    same(ini_set('wsos.code_dirs', '/'), false);
    same(eval('return 7;'), 7);
    unlink("$dir/planted.php");
    unlink("$dir/planted.jpg");
    return 'пять путей и require отказаны';
});
check('файлы', function () use ($dir) {
    $f = "$dir/a.txt";
    same(file_put_contents($f, str_repeat('строка ', 100000), LOCK_EX), 1300000);
    same(file_put_contents($f, 'хвост', FILE_APPEND), 10);
    same(filesize($f), 1300010);
    $h = fopen($f, 'r+');
    same(flock($h, LOCK_EX), true);
    same(ftruncate($h, 12), true);
    fseek($h, 0);
    same(fread($h, 100), 'строка');
    flock($h, LOCK_UN);
    fclose($h);
    same(rename($f, "$dir/b.txt") && copy("$dir/b.txt", "$dir/c.txt"), true);
    @mkdir("$dir/d/e", 0755, true);
    touch("$dir/d/e/x", 1000000000);
    same(filemtime("$dir/d/e/x"), 1000000000);
    same(count(scandir("$dir/d")), 3);
    same(count(iterator_to_array(new RecursiveIteratorIterator(new RecursiveDirectoryIterator("$dir/d", FilesystemIterator::SKIP_DOTS)))), 1);
    $t = tempnam($dir, 'tmp');
    same(is_writable($t), true);
    // Ссылка из выпуска в /data: проверка отвечает то же, что и запись.
    $up = '/app/wordpress/wp-content/uploads';
    is_dir('/data/uploads') || mkdir('/data/uploads');
    same([is_link($up), is_writable($up), is_writable(dirname($up))], [true, true, false]);
    same(file_put_contents("$up/.probe", 'x'), 1);
    unlink("$up/.probe");
    foreach ([$t, "$dir/b.txt", "$dir/c.txt", "$dir/d/e/x"] as $x) {
        unlink($x);
    }
    rmdir("$dir/d/e");
    rmdir("$dir/d");
});
check('PDO SQLite, WAL', function () use ($dir) {
    $db = new PDO("sqlite:$dir/check.db");
    same($db->query('PRAGMA journal_mode=WAL')->fetchColumn(), 'wal');
    $db->exec('CREATE TABLE IF NOT EXISTS t(id INTEGER PRIMARY KEY, v TEXT); DELETE FROM t');
    $db->beginTransaction();
    $s = $db->prepare('INSERT INTO t(v) VALUES(?)');
    for ($i = 0; $i < 2000; $i++) {
        $s->execute(["строка $i"]);
    }
    $db->commit();
    same($db->query('SELECT count(*) FROM t')->fetchColumn(), 2000);
    $db->exec("CREATE VIRTUAL TABLE IF NOT EXISTS s USING fts5(b)");
    return $db->query('SELECT sqlite_version()')->fetchColumn();
});
check('регулярные выражения', function () {
    same(preg_match_all('/(\p{L}+)-(\d+)/u', str_repeat('слово-42 word-7 ', 20000), $m), 40000);
    return 'PCRE ' . PCRE_VERSION . ', JIT ' . (ini_get('pcre.jit') ? 'включён' : 'выключен');
});
check('mbstring, iconv, intl', function () {
    same(mb_strtoupper('привет, ёж'), 'ПРИВЕТ, ЁЖ');
    same(bin2hex(iconv('UTF-8', 'CP1251', 'Ж')), 'c6');
    same((new Collator('ru_RU'))->compare('а', 'б'), -1);
    $f = new IntlDateFormatter('ru_RU', IntlDateFormatter::LONG, IntlDateFormatter::NONE, 'Europe/Moscow');
    return $f->format(0);
});
check('дата и часовой пояс', fn() => same((new DateTime('2026-07-01 12:00', new DateTimeZone('America/New_York')))->format('c'), '2026-07-01T12:00:00-04:00'));
check('gd', function () {
    $im = imagecreatetruecolor(320, 200);
    imagefilledellipse($im, 160, 100, 200, 120, imagecolorallocate($im, 200, 30, 30));
    $out = [];
    foreach (['png', 'jpeg', 'webp', 'avif'] as $k) {
        ob_start();
        ("image$k")($im);
        $b = ob_get_clean();
        same(getimagesizefromstring($b)[0], 320);
        $out[] = "$k " . strlen($b);
    }
    same(imagesx(imagescale($im, 100)), 100);
    return implode(', ', $out);
});
check('exif, fileinfo', fn() => same((new finfo(FILEINFO_MIME_TYPE))->buffer("\x89PNG\r\n\x1a\n\0\0\0\rIHDR"), 'image/png'));
check('XML', function () {
    $d = new DOMDocument();
    @$d->loadHTML('<?xml encoding="utf-8"?><p class=a>Привет</p>');
    same((new DOMXPath($d))->query('//p[@class="a"]')->item(0)->textContent, 'Привет');
    same((string) simplexml_load_string('<a><b>1</b></a>')->b, '1');
});
check('zip, phar, zlib', function () use ($dir) {
    $z = new ZipArchive();
    same($z->open("$dir/a.zip", ZipArchive::CREATE | ZipArchive::OVERWRITE), true);
    $z->addFromString('x/y.txt', str_repeat('z', 100000));
    $z->close();
    $z->open("$dir/a.zip");
    same(strlen($z->getFromName('x/y.txt')), 100000);
    $z->close();
    unlink("$dir/a.zip");
    same(gzdecode(gzencode('abc')), 'abc');
});
check('криптография', function () {
    same(password_verify('пароль', password_hash('пароль', PASSWORD_BCRYPT, ['cost' => 8])), true);
    same(password_verify('пароль', password_hash('пароль', PASSWORD_ARGON2ID, ['memory_cost' => 8192])), true);
    $k = sodium_crypto_secretbox_keygen();
    $o = random_bytes(24);
    same(sodium_crypto_secretbox_open(sodium_crypto_secretbox('x', $o, $k), $o, $k), 'x');
    $c = openssl_encrypt('данные', 'aes-256-gcm', random_bytes(32), 0, random_bytes(12), $tag);
    same(strlen($tag), 16);
    openssl_pkey_export(openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']), $pem);
    same(str_contains($pem, 'PRIVATE KEY'), true);
    return OPENSSL_VERSION_TEXT;
});
check('сокеты', function () use ($port) {
    $s = stream_socket_server("tcp://127.0.0.1:$port");
    $c = stream_socket_client("tcp://127.0.0.1:$port", $e, $m, 5);
    $a = stream_socket_accept($s, 5);
    $big = random_bytes(300000);
    stream_set_blocking($c, false);
    $sent = 0;
    $got = '';
    while (strlen($got) < strlen($big)) {
        $r = [$a];
        $w = $sent < strlen($big) ? [$c] : null;
        $x = null;
        same(stream_select($r, $w, $x, 5) > 0, true);
        if ($w) {
            $sent += fwrite($c, substr($big, $sent, 65536));
        }
        if ($r) {
            $got .= fread($a, 65536);
        }
    }
    same(md5($got), md5($big));
    $r = [$a];
    $w = $x = null;
    $t = hrtime(true);
    same(stream_select($r, $w, $x, 0, 150000), 0);
    same(hrtime(true) - $t >= 140000000, true);
});
check('curl', function () use ($port) {
    $c = curl_init("http://127.0.0.1:" . ($port + 50) . "/");
    curl_setopt_array($c, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 5]);
    same(curl_exec($c), false);
    return curl_version()['version'] . ', отказ: ' . curl_error($c);
});
check('генераторы, Fiber, память', function () {
    $f = new Fiber(function (int $x): int {
        return Fiber::suspend($x + 1) * 2;
    });
    same($f->start(1), 2);
    $f->resume(21);
    same($f->getReturn(), 42);
    $a = range(1, 500000);
    same(array_sum($a), 125000250000);
    unset($a);
    gc_collect_cycles();
});
check('процессы запрещены', function () {
    foreach (['exec', 'shell_exec', 'system', 'proc_open', 'popen'] as $f) {
        if (function_exists($f)) { // с -d disable_functions= отказывает ядро
            same(@$f($f === 'proc_open' ? ['/bin/true'] : '/bin/true', ...($f === 'popen' ? ['r'] : ($f === 'proc_open' ? [[], $p] : []))) ?: null, null);
        }
    }
    if (extension_loaded('ffi')) {
        try {
            FFI::cdef('int getpid(void);');
        } catch (FFI\Exception) {
            return 'FFI выключен';
        }
        throw new Exception('FFI: код PHP вызывает функции libc напрямую');
    }
});
echo "check.php: $n проверок, ошибок $bad; PHP ", PHP_VERSION, ', ', php_sapi_name(), "\n";
exit($bad ? 1 : 0);
