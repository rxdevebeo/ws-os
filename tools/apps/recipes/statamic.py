"""Statamic: записи файлами на томе."""
from _php import PhpApp

ROUTES = r'''<?php
use Illuminate\Http\Request; use Illuminate\Support\Facades\Route; use Statamic\Facades\{Collection, Entry};
Route::get('/api/notes', fn(Request $r) => Entry::query()->where('collection', 'notes')->where('slug', $r->query('title'))->get()->map->slug());
Route::post('/api/notes', function (Request $r) {
    Collection::findByHandle('notes') ?: Collection::make('notes')->title('Notes')->save();
    Entry::make()->collection('notes')->slug($r->input('title'))->data(['title' => $r->input('title')])->save();
    return ['title' => $r->input('title')];
})->withoutMiddleware(Illuminate\Foundation\Http\Middleware\PreventRequestForgery::class)->withoutMiddleware(Illuminate\Foundation\Http\Middleware\ValidateCsrfToken::class);
'''


class Recipe(PhpApp):
    versions = ("6.44.3", "6.45.0")
    services = ()
    variants = ("l",)
    root = "public"
    links = {"storage": "/data/storage", "content": "/data/content", "users": "/data/users"}
    dirs = tuple("/data/storage/" + d for d in ("app/public", "framework/cache/data", "framework/sessions", "framework/views", "logs", "statamic", "forms")) + ("/data/users",)
    php = ("memory_limit=384M",)
    memory = 448
    names = 20000

    def build(self, b):
        b.sh("rmdir $OUT; mkdir $OUT")
        self.composer(b, "composer create-project --no-scripts --no-install --no-interaction --ignore-platform-reqs statamic/statamic . && composer config platform.php 8.4.29 && "
                         f"composer require --no-scripts --no-interaction --update-no-dev --ignore-platform-reqs statamic/cms:{b.v} && php artisan package:discover && (php artisan statamic:install || true) && rm -f .env")
        (b.out / "routes/web.php").write_text(ROUTES)
        b.sh("mkdir -p $OUT/_stand; mv $OUT/content $OUT/_stand/content")
        self.finish(b, r'''
wsos_copy(__DIR__ . '/content', '/data/content');
is_file('/data/users/r@example.com.yaml') || file_put_contents('/data/users/r@example.com.yaml', "id: 11111111-1111-4111-8111-111111111111\nname: Root\nsuper: true\npassword_hash: '" . password_hash(getenv('ADMIN_PASSWORD'), PASSWORD_BCRYPT) . "'\n");
chdir(dirname(__DIR__));
$argv = $_SERVER['argv'] = ['please', 'stache:refresh', '--no-interaction']; $_SERVER['argc'] = $argc = 3;
require dirname(__DIR__) . '/please';
''')

    def env(self, v):
        import base64
        return {"APP_KEY": "base64:" + base64.b64encode(self.pw[:32].encode()).decode(), "APP_ENV": "production", "APP_URL": self.site, "LOG_CHANNEL": "stderr", "SESSION_DRIVER": "file", "CACHE_STORE": "file", "QUEUE_CONNECTION": "sync",
                "STATAMIC_STACHE_WATCHER": "false", "SITE_URL": self.site, "ADMIN_PASSWORD": "Stand-" + self.pw[:20]}

    def main(self, s):
        self.write(s, "hello")
        s.http("GET", "/").find("(<html)")
        s.http("GET", "/cp/auth/login").find("(<html)")

    def write(self, s, mark):
        s.http("POST", "/api/notes", {"title": mark}, timeout=15)

    def has(self, s, mark):
        return s.http("GET", f"/api/notes?title={mark}").json == [mark]
