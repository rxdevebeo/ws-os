// HTTP-сервис на ASP.NET Core — проверка NativeAOT под профилем `native`.
// SQLite — статическая библиотека, вызовы — прямой P/Invoke (без NuGet).
//
// - GET /healthz — готовность;
// - POST /notes (текст), GET /notes — запись и чтение SQLite (WAL);
// - GET /file?size=N — запись, переименование, чтение и удаление файла;
// - GET /sleep?ms=N — таймер; GET /cpu — работа в пуле потоков;
// - GET /exec — просит исполняемую память: под профилем без `exec` ядро
//   отказывает, ответ — `denied`;
// - GET /spawn — запускает программу: в WS-OS процессов нет, ответ —
//   `refused`, сервис работает дальше.
//
// Окружение: PORT (3000), DB_PATH (файл базы), DATA_DIR (файлы).
// SIGTERM — мягкая остановка: начатые запросы дорабатывают.

using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json.Serialization;

var port = Environment.GetEnvironmentVariable("PORT") ?? "3000";
var dir = Environment.GetEnvironmentVariable("DATA_DIR") ?? ".";
var db = new Db(Environment.GetEnvironmentVariable("DB_PATH") ?? "notes.db");

var builder = WebApplication.CreateSlimBuilder(args);
builder.WebHost.UseUrls($"http://0.0.0.0:{port}");
builder.Logging.ClearProviders();
builder.Services.ConfigureHttpJsonOptions(o => o.SerializerOptions.TypeInfoResolverChain.Insert(0, Json.Default));
var app = builder.Build();

app.MapGet("/healthz", () => "ok");
app.MapPost("/notes", async (HttpRequest req) =>
{
    using var r = new StreamReader(req.Body, Encoding.UTF8);
    var text = await r.ReadToEndAsync();
    return await Task.Run(() => db.Add(text));
});
app.MapGet("/notes", () => Task.Run(db.List));
app.MapGet("/file", async (int size) =>
{
    size = Math.Min(size, 8 << 20);
    string tmp = Path.Combine(dir, "probe.tmp"), path = Path.Combine(dir, "probe.bin");
    await File.WriteAllBytesAsync(tmp, Enumerable.Repeat((byte)7, size).ToArray());
    File.Move(tmp, path, true);
    var read = (await File.ReadAllBytesAsync(path)).Length;
    File.Delete(path);
    return read.ToString();
});
app.MapGet("/sleep", async (int ms) =>
{
    await Task.Delay(Math.Min(ms, 10_000));
    return "slept";
});
app.MapGet("/cpu", () => Task.Run(() =>
{
    ulong s = 0;
    for (ulong x = 0; x < 50_000_000; x++) s = unchecked(s * 31 + x);
    return s.ToString();
}));
app.MapGet("/exec", () =>
{
    const int ReadExec = 1 | 4, PrivateAnon = 2 | 0x20;
    var p = Native.mmap(0, 4096, ReadExec, PrivateAnon, -1, 0);
    return p == -1 ? "denied" : "allowed";
});
app.MapGet("/spawn", () =>
{
    try
    {
        using var p = Process.Start("/bin/dotnet-app");
        p?.WaitForExit();
        return "spawned";
    }
    catch (Exception)
    {
        return "refused";
    }
});
app.Lifetime.ApplicationStarted.Register(() => Console.WriteLine($"dotnet: слушает {port}"));
app.Run();
Console.WriteLine("dotnet: остановлен");

record Note(long Id, string Text);

[JsonSerializable(typeof(List<Note>))]
[JsonSerializable(typeof(long))]
[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
partial class Json : JsonSerializerContext;

static partial class Native
{
    [LibraryImport("libc", SetLastError = true)]
    public static partial nint mmap(nint addr, nuint len, int prot, int flags, int fd, long off);
}

/// Одно соединение SQLite под замком: запись с synchronous=FULL.
sealed partial class Db
{
    const int Ok = 0, Row = 100, Done = 101;
    readonly nint h;

    public Db(string path)
    {
        Check(sqlite3_open_v2(path, out h, 0x2 | 0x4 | 0x10000, 0)); // READWRITE | CREATE | FULLMUTEX
        Exec("pragma journal_mode=wal; pragma synchronous=full; " +
             "create table if not exists notes(id integer primary key, text text not null)");
    }

    public long Add(string text)
    {
        lock (this)
        {
            var st = Prepare("insert into notes(text) values (?1)");
            try
            {
                var b = Encoding.UTF8.GetBytes(text);
                Check(sqlite3_bind_text(st, 1, b, b.Length, -1)); // SQLITE_TRANSIENT
                if (sqlite3_step(st) != Done) Check(1);
                return sqlite3_last_insert_rowid(h);
            }
            finally { sqlite3_finalize(st); }
        }
    }

    public List<Note> List()
    {
        lock (this)
        {
            var st = Prepare("select id, text from notes order by id desc limit 100");
            try
            {
                var notes = new List<Note>();
                while (sqlite3_step(st) == Row)
                    notes.Add(new Note(sqlite3_column_int64(st, 0),
                        Marshal.PtrToStringUTF8(sqlite3_column_text(st, 1), sqlite3_column_bytes(st, 1))));
                return notes;
            }
            finally { sqlite3_finalize(st); }
        }
    }

    void Exec(string sql) => Check(sqlite3_exec(h, sql, 0, 0, 0));

    nint Prepare(string sql)
    {
        Check(sqlite3_prepare_v2(h, sql, -1, out var st, 0));
        return st;
    }

    void Check(int rc)
    {
        if (rc != Ok) throw new InvalidOperationException($"sqlite {rc}: {Marshal.PtrToStringUTF8(sqlite3_errmsg(h))}");
    }

    [LibraryImport("sqlite3", StringMarshalling = StringMarshalling.Utf8)]
    private static partial int sqlite3_open_v2(string name, out nint db, int flags, nint vfs);
    [LibraryImport("sqlite3", StringMarshalling = StringMarshalling.Utf8)]
    private static partial int sqlite3_exec(nint db, string sql, nint cb, nint arg, nint err);
    [LibraryImport("sqlite3", StringMarshalling = StringMarshalling.Utf8)]
    private static partial int sqlite3_prepare_v2(nint db, string sql, int len, out nint st, nint tail);
    [LibraryImport("sqlite3")]
    private static partial int sqlite3_bind_text(nint st, int i, byte[] text, int len, nint destructor);
    [LibraryImport("sqlite3")]
    private static partial int sqlite3_step(nint st);
    [LibraryImport("sqlite3")]
    private static partial long sqlite3_column_int64(nint st, int i);
    [LibraryImport("sqlite3")]
    private static partial nint sqlite3_column_text(nint st, int i);
    [LibraryImport("sqlite3")]
    private static partial int sqlite3_column_bytes(nint st, int i);
    [LibraryImport("sqlite3")]
    private static partial int sqlite3_finalize(nint st);
    [LibraryImport("sqlite3")]
    private static partial long sqlite3_last_insert_rowid(nint db);
    [LibraryImport("sqlite3")]
    private static partial nint sqlite3_errmsg(nint db);
}
