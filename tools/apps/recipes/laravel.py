"""Laravel: заметки; запись — заданием очереди, рабочий очереди — отдельная программа."""
import time
from _php import PhpApp

ROUTES = r'''<?php
use Illuminate\Http\Request; use Illuminate\Support\Facades\{DB, Route};
Route::get('/', fn() => '<h1>notes: ' . DB::table('notes')->count() . '</h1>');
Route::get('/api/notes', fn(Request $r) => DB::table('notes')->where('title', $r->query('title'))->get());
Route::post('/api/notes', function (Request $r) { App\Jobs\AddNote::dispatch($r->input('title')); return ['title' => $r->input('title')]; })->withoutMiddleware(Illuminate\Foundation\Http\Middleware\PreventRequestForgery::class)->withoutMiddleware(Illuminate\Foundation\Http\Middleware\ValidateCsrfToken::class);
'''
JOB = r'''<?php
namespace App\Jobs;
class AddNote implements \Illuminate\Contracts\Queue\ShouldQueue {
    use \Illuminate\Foundation\Queue\Queueable;
    public $tries = 0; public $backoff = 1;
    public function __construct(public string $title) {}
    public function handle(): void { \Illuminate\Support\Facades\DB::table('notes')->insertOrIgnore(['title' => $this->title]); }
}
'''
MIGRATION = r'''<?php
return new class extends Illuminate\Database\Migrations\Migration {
    public function up(): void { Illuminate\Support\Facades\Schema::create('notes', function ($t) { $t->string('title')->primary(); }); }
};
'''


class Recipe(PhpApp):
    versions = ("13.48.0", "13.49.0")
    services = ("pg", "valkey")
    root = "public"
    links = {"storage": "/data/storage"}
    dirs = tuple("/data/storage/" + d for d in ("app/public", "framework/cache/data", "framework/sessions", "framework/views", "logs"))
    code_ = {"routes/web.php": ROUTES, "app/Jobs/AddNote.php": JOB, "database/migrations/2026_01_01_000000_notes.php": MIGRATION}

    def build(self, b):
        b.sh("rmdir $OUT; mkdir $OUT")
        self.composer(b, "composer create-project --no-scripts --no-install --no-interaction laravel/laravel . '^13' && composer config platform.php 8.4.29 && "
                         f"composer require --no-scripts --no-interaction --update-no-dev --ignore-platform-req=ext-* laravel/framework:~{b.v} && php artisan package:discover")
        for path, text in self.code_.items():
            (b.out / path).parent.mkdir(parents=True, exist_ok=True)
            (b.out / path).write_text(text)
        self.finish(b, r'''
chdir(dirname(__DIR__));
$db = '/data/database.sqlite'; file_exists($db) || touch($db);
$argv = $_SERVER['argv'] = ['artisan', 'migrate', '--force', '--no-interaction'];
$_SERVER['argc'] = $argc = 4;
require dirname(__DIR__) . '/artisan';
''')

    def env(self, v):
        import base64
        t = self.target
        e = {"APP_KEY": "base64:" + base64.b64encode(self.pw[:32].encode()).decode(), "APP_ENV": "production", "APP_URL": self.site, "LOG_CHANNEL": "stderr", "SESSION_DRIVER": "database", "CACHE_STORE": "database",
             "SITE_URL": self.site, "ADMIN_PASSWORD": "x", "DB_CONNECTION": "sqlite", "DB_DATABASE": "/data/database.sqlite", "QUEUE_CONNECTION": "database"}
        if v == "p":
            e |= {"DB_CONNECTION": "pgsql", "DB_HOST": t.host, "DB_PORT": "5432", "DB_DATABASE": self.name, "DB_USERNAME": self.name, "DB_PASSWORD": self.pw, "QUEUE_CONNECTION": "redis", "REDIS_CLIENT": "phpredis",
                  "REDIS_HOST": t.host, "REDIS_PORT": str(t.port("valkey")), "REDIS_PASSWORD": self.pw, "REDIS_DB": str(self.db), "REDIS_CACHE_DB": str(self.db), "CACHE_STORE": "redis"}
        return e

    def programs(self, v):
        p = super().programs(v)
        return p | {"worker": dict(command=["/bin/php", "-d", f"wsos.code_dirs={self.code}", "-d", "max_execution_time=0", "/app/laravel/artisan", "queue:work", "--sleep=1", "--tries=0"], env=self.env(v), file_locks=True, memory_mib=256)}

    def main(self, s):
        self.write(s, "hello")
        assert self.has(s, "hello")
        s.http("GET", "/").find(r"(notes: \d+)")

    def write(self, s, mark):
        s.http("POST", "/api/notes", {"title": mark}, timeout=10)

    def has(self, s, mark):
        for _ in range(240):  # прерванное задание очередь возвращает через 90 с
            if s.http("GET", f"/api/notes?title={mark}").json:
                return True
            time.sleep(0.5)
        return False
