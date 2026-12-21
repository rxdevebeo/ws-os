//! Сервис на axum с SQLite — проверка профиля `native`.
//!
//! - `GET /healthz` — готовность;
//! - `POST /notes` (текст), `GET /notes` — запись и чтение SQLite (WAL);
//! - `GET /file?size=N` — запись, переименование, чтение и удаление файла;
//! - `GET /sleep?ms=N` — таймер; `GET /cpu` — работа в пуле потоков;
//! - `GET /exec` — просит исполняемую память: под профилем без `exec` ядро
//!   отказывает, ответ — `denied`;
//! - `GET /spawn` — запускает программу: в WS-OS процессов нет, ответ —
//!   `refused`, сервис работает дальше.
//!
//! Окружение: `PORT` (3000), `DB_PATH` (файл базы), `DATA_DIR` (файлы).
//! `SIGTERM` — мягкая остановка: начатые запросы дорабатывают.

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct App {
    db: Mutex<Connection>,
    dir: PathBuf,
}

type Shared = State<Arc<App>>;
type Failed = (StatusCode, String);

fn failed(e: impl std::fmt::Display) -> Failed {
    (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
}

/// Работа, которая блокирует поток, — в пуле `spawn_blocking`.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, Failed> + Send + 'static,
) -> Result<T, Failed> {
    tokio::task::spawn_blocking(f).await.map_err(failed)?
}

#[derive(Serialize)]
struct Note {
    id: i64,
    text: String,
}

async fn add(State(app): Shared, text: String) -> Result<Json<i64>, Failed> {
    blocking(move || {
        let db = app.db.lock().map_err(failed)?;
        db.execute("insert into notes(text) values (?1)", [&text])
            .map_err(failed)?;
        Ok(Json(db.last_insert_rowid()))
    })
    .await
}

async fn list(State(app): Shared) -> Result<Json<Vec<Note>>, Failed> {
    blocking(move || {
        let db = app.db.lock().map_err(failed)?;
        let mut q = db
            .prepare_cached("select id, text from notes order by id desc limit 100")
            .map_err(failed)?;
        let rows = q
            .query_map([], |r| {
                Ok(Note {
                    id: r.get(0)?,
                    text: r.get(1)?,
                })
            })
            .map_err(failed)?;
        rows.collect::<Result<_, _>>().map(Json).map_err(failed)
    })
    .await
}

#[derive(Deserialize)]
struct FileArgs {
    size: usize,
}

async fn file(State(app): Shared, Query(a): Query<FileArgs>) -> Result<String, Failed> {
    let size = a.size.min(8 << 20);
    let (tmp, path) = (app.dir.join("probe.tmp"), app.dir.join("probe.bin"));
    tokio::fs::write(&tmp, vec![7u8; size])
        .await
        .map_err(failed)?;
    tokio::fs::rename(&tmp, &path).await.map_err(failed)?;
    let read = tokio::fs::read(&path).await.map_err(failed)?.len();
    tokio::fs::remove_file(&path).await.map_err(failed)?;
    Ok(read.to_string())
}

#[derive(Deserialize)]
struct SleepArgs {
    ms: u64,
}

async fn sleep(Query(a): Query<SleepArgs>) -> &'static str {
    tokio::time::sleep(Duration::from_millis(a.ms.min(10_000))).await;
    "slept"
}

async fn cpu() -> Result<String, Failed> {
    blocking(|| {
        let sum = (0..50_000_000u64).fold(0u64, |s, x| s.wrapping_mul(31).wrapping_add(x));
        Ok(sum.to_string())
    })
    .await
}

unsafe extern "C" {
    fn mmap(addr: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut u8;
}

async fn exec() -> &'static str {
    const READ_EXEC: i32 = 1 | 4;
    const PRIVATE_ANON: i32 = 2 | 0x20;
    // SAFETY: новое анонимное отображение по адресу, который выбирает ядро;
    // к памяти программа не обращается.
    let p = unsafe { mmap(std::ptr::null_mut(), 4096, READ_EXEC, PRIVATE_ANON, -1, 0) };
    if p as isize == -1 {
        "denied"
    } else {
        "allowed"
    }
}

async fn spawn() -> Result<&'static str, Failed> {
    blocking(|| {
        Ok(match std::process::Command::new("/bin/native").status() {
            Ok(_) => "spawned",
            Err(_) => "refused",
        })
    })
    .await
}

async fn stopped() {
    use tokio::signal::unix::{SignalKind, signal};
    match signal(SignalKind::terminate()) {
        Ok(mut s) => {
            s.recv().await;
        }
        Err(e) => {
            eprintln!("SIGTERM: {e}");
            std::future::pending::<()>().await;
        }
    }
}

fn open(path: &str) -> rusqlite::Result<Connection> {
    let db = Connection::open(path)?;
    db.pragma_update(None, "journal_mode", "wal")?;
    db.pragma_update(None, "synchronous", "full")?;
    db.execute_batch(
        "create table if not exists notes(id integer primary key, text text not null)",
    )?;
    Ok(db)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let var = |name: &str, default: &str| std::env::var(name).unwrap_or_else(|_| default.into());
    let port: u16 = var("PORT", "3000").parse()?;
    let app = Arc::new(App {
        db: Mutex::new(open(&var("DB_PATH", "notes.db"))?),
        dir: var("DATA_DIR", ".").into(),
    });
    let routes = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/notes", get(list).post(add))
        .route("/file", get(file))
        .route("/sleep", get(sleep))
        .route("/cpu", get(cpu))
        .route("/exec", get(exec))
        .route("/spawn", get(spawn))
        .with_state(app);
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", port)).await?;
    println!("native: слушает {port}");
    axum::serve(listener, routes)
        .with_graceful_shutdown(stopped())
        .await?;
    println!("native: остановлен");
    Ok(())
}
