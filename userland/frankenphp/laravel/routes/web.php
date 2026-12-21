<?php
// Проверочное приложение для FrankenPHP.
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;

Route::view('/', 'welcome');
Route::get('/notes', fn () => DB::table('notes')->orderByDesc('id')->get(['id', 'text']));
Route::post('/notes', fn (Request $r) => ['id' => DB::table('notes')->insertGetId(['text' => $r->getContent()])]);
// Растёт, только если приложение остаётся в памяти между запросами.
Route::get('/count', function () {
    static $n = 0;

    return (string) ++$n;
});
// Сессия — в базе.
Route::get('/visits', function (Request $r) {
    $r->session()->put('n', $r->session()->get('n', 0) + 1);

    return (string) $r->session()->get('n');
});
// Бесконечный цикл: его обрывает max_execution_time.
Route::get('/spin', function () {
    while (true) {
        $x = ($x ?? 0) + 1;
    }
});
Route::get('/sleep', function (Request $r) {
    usleep(1000 * min(30000, (int) $r->query('ms')));

    return 'slept';
});
