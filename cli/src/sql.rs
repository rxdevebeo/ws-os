//! `wsos sql`: разовый запрос к базе на сервере. Выполняет его задание
//! манифеста с ключом `sql` — клиент базы в ring 3: пароль базы машину не
//! покидает, а писать не даёт сама база.

use crate::console::{Console, console_word};
use crate::data::seen;
use std::io::{IsTerminal as _, Read as _, Write as _};

/// Столько принимает ядро (`SQL_MAX_QUERY` в `kernel/src/apps.rs`).
const MAX_QUERY: u64 = 64 * 1024;

pub fn sql(host: &str, job: Option<&str>, query: Option<&str>, write: bool) -> Result<(), String> {
    let console = Console::new(host);
    let Some(job) = job else {
        let list = console.output(&["jobs"])?;
        let jobs: Vec<&str> = list
            .lines()
            .filter(|l| l.ends_with(" (sql)") || l.ends_with(" (sql write)"))
            .collect();
        if jobs.is_empty() {
            return Err("this release has no job with sql = \"read\" (docs/technical/OPERATIONS.md, Query the database)".into());
        }
        println!("{}", seen(&jobs.join("\n"), true));
        return Ok(());
    };
    let job = console_word("JOB", job)?;
    let query = match query {
        Some(q) => q.as_bytes().to_vec(),
        None => {
            if std::io::stdin().is_terminal() {
                eprintln!("wsos: the query, then Ctrl+D (Windows: Ctrl+Z and Enter)");
            }
            let mut q = Vec::new();
            std::io::stdin()
                .take(MAX_QUERY + 1)
                .read_to_end(&mut q)
                .map_err(|e| format!("stdin: {e}"))?;
            q
        }
    };
    if query.len() as u64 > MAX_QUERY {
        return Err(format!("the query is longer than {} KiB", MAX_QUERY / 1024));
    }
    let words: &[&str] = if write {
        &["sql", "write", job]
    } else {
        &["sql", job]
    };
    let answer = console
        .bytes_from(words, &query)
        .map_err(|e| seen(&e, true))?;
    let mut out = std::io::stdout();
    // Строки базы писали посетители: терминалу — без знаков управления.
    let written = if out.is_terminal() {
        out.write_all(seen(&String::from_utf8_lossy(&answer), true).as_bytes())
    } else {
        out.write_all(&answer)
    };
    written.map_err(|e| e.to_string())
}
