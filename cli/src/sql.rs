//! `wsos sql`: разовый запрос к базе на сервере. Выполняет его задание
//! манифеста с ключом `sql` — клиент базы в ring 3: пароль базы машину не
//! покидает, а писать не даёт сама база.
//!
//! У SQLite клиента на сервере нет: база приходит из снимка, и запрос
//! выполняет SQLite из Python на этом компьютере (`sql.py`), в памяти.

use crate::console::{Console, console_word};
use crate::data::seen;
use std::io::{IsTerminal as _, Read as _, Write as _};
use std::process::Stdio;

/// Столько принимает ядро (`SQL_MAX_QUERY` в `kernel/src/apps.rs`).
const MAX_QUERY: u64 = 64 * 1024;
/// Запрос к копии SQLite: срок и ответ — как у задания с `sql = "read"`.
const SECONDS: u64 = 30;
const MAX_ANSWER: u64 = 8 << 20;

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
    let query = text(query)?;
    let words: &[&str] = if write {
        &["sql", "write", job]
    } else {
        &["sql", job]
    };
    print(&console.bytes_from(words, &query).map_err(|e| seen(&e, true))?)
}

/// Запрос к базе SQLite программы: `path` в её `/data`, из снимка.
pub fn sqlite(host: &str, program: &str, path: &str, query: Option<&str>, snapshot: Option<&str>) -> Result<(), String> {
    // До снимка: без Python он не нужен.
    let python = crate::dev::python()?;
    let query = text(query)?;
    if std::str::from_utf8(&query).is_err() {
        return Err("the query is not UTF-8".into());
    }
    let db = crate::data::database(&Console::new(host), program, path, snapshot)?;
    let (answer, error) = run(python, &query, &db, SECONDS)?;
    print(&answer)?;
    error.map_or(Ok(()), |e| Err(seen(&e, true)))
}

/// Ответ и, если запрос не удался, причина: строки до неё тоже нужны.
fn run(
    mut python: std::process::Command,
    query: &[u8],
    db: &[u8],
    seconds: u64,
) -> Result<(Vec<u8>, Option<String>), String> {
    let limits = [query.len() as u64, seconds, MAX_ANSWER].map(|n| n.to_string());
    let mut child = python
        .args(["-I", "-c", include_str!("sql.py")])
        .args(limits)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("python: {e}"))?;
    let mut input = child.stdin.take().expect("stdin piped");
    // Не дочитал — причина в его stderr.
    let _ = input.write_all(query).and_then(|()| input.write_all(db));
    drop(input);
    let out = child.wait_with_output().map_err(|e| format!("python: {e}"))?;
    let said = String::from_utf8_lossy(&out.stderr).trim_end().to_string();
    let error = match said {
        _ if out.status.success() => None,
        said if said.is_empty() => Some(format!("python: {}", out.status)),
        said => Some(said),
    };
    Ok((out.stdout, error))
}

fn text(query: Option<&str>) -> Result<Vec<u8>, String> {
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
    Ok(query)
}

fn print(answer: &[u8]) -> Result<(), String> {
    let mut out = std::io::stdout();
    // Строки базы писали посетители: терминалу — без знаков управления.
    let written = if out.is_terminal() {
        out.write_all(seen(&String::from_utf8_lossy(answer), true).as_bytes())
    } else {
        out.write_all(answer)
    };
    written.map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite::{Bytes, Db};
    use std::process::Command;

    fn python() -> Option<Command> {
        let python = crate::dev::python().ok();
        if python.is_none() {
            eprintln!("skip: no python3");
        }
        python
    }

    fn ask(db: &[u8], query: &str) -> (String, Option<String>) {
        let (answer, error) = run(python().unwrap(), query.as_bytes(), db, 5).unwrap();
        (String::from_utf8(answer).unwrap(), error)
    }

    /// База из файлов снимка: журналы применяет `Db::flat`.
    #[test]
    fn a_query_sees_the_snapshot_and_only_reads() {
        let Some(mut maker) = python() else { return };
        let dir = std::env::temp_dir().join(format!("wsos-sql-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let made = maker
            .args(["-I", "-c", include_str!("../tests/sqlite.py")])
            .arg(&dir)
            .status();
        assert!(made.unwrap().success());
        let mut plain = Vec::new();
        for name in ["plain", "wal", "utf16", "wide", "vacuum", "journal"] {
            let [file, wal, journal] = ["", "-wal", "-journal"]
                .map(|t| std::fs::read(dir.join(format!("{name}.db{t}"))).unwrap_or_default());
            let [file, wal, journal] = [&file, &wal, &journal].map(|b| Bytes::Memory(b));
            let db = Db::open(file, wal, journal).unwrap();
            assert!(db.flat(4096).unwrap_err().contains("more than"));
            let db = db.flat(1 << 30).unwrap();
            let (out, error) = ask(
                &db,
                "PRAGMA integrity_check; SELECT count(*) n, max(late) FROM users; SELECT v FROM last;
                 SELECT name, note, x, x'00ff' b, 'a' || char(9, 10, 92) t FROM users WHERE id = 3 -- end",
            );
            let last = if name == "wal" { "committed last\n" } else { "" };
            assert_eq!(
                (out, error),
                (
                    format!(
                        "integrity_check\nok\nn\tmax(late)\n5000\t7\nv\n{last}name\tnote\tx\tb\tt\nимя 3\tNULL\t-1.5\tx'00ff'\ta\\t\\n\\\\\n"
                    ),
                    None
                ),
                "{name}"
            );
            plain = db;
        }
        std::fs::remove_dir_all(&dir).unwrap();

        let outside = std::env::temp_dir().join(format!("wsos-sql-out-{}", std::process::id()));
        let attach = format!("ATTACH '{}' AS x", outside.display());
        for bad in [
            "DELETE FROM users",
            "UPDATE users SET x = 1",
            "INSERT INTO last VALUES (1)",
            "DROP TABLE users",
            "CREATE TEMP TABLE t (i)",
            "PRAGMA query_only = OFF",
            "PRAGMA writable_schema = ON",
            "SELECT load_extension('x')",
            "VACUUM INTO 'x.db'",
            &attach,
        ] {
            let (out, error) = ask(&plain, bad);
            assert!(out.is_empty() && error.as_ref().is_some_and(|e| e.contains("may only read")), "{bad}: {out} {error:?}");
        }
        assert!(!outside.exists());

        // Строки до ошибки приходят, ошибка — следом.
        let (out, error) = ask(&plain, "SELECT 1; SELECT absent");
        assert_eq!((out.as_str(), error.as_deref()), ("1\n1\n", Some("no such column: absent")));
        let (_, error) = ask(&plain, "WITH RECURSIVE n AS (SELECT 1 i UNION ALL SELECT i + 1 FROM n) SELECT max(i) FROM n");
        assert_eq!(error.as_deref(), Some("stopped after 5 s"));
        let (out, error) = ask(&plain, "SELECT a.note FROM users a, users b WHERE a.id = 5000");
        assert!(out.len() as u64 <= MAX_ANSWER && error.unwrap().contains("the answer is cut"));
        let (_, error) = ask(&plain, "SELECT length(hex(zeroblob(900000000)))");
        assert!(error.as_ref().is_some_and(|e| e.contains("memory") || e.contains("too big")), "{error:?}");
        // Испорченная база — отказ, а не падение.
        let mut bad = plain.clone();
        bad[4096..40_000].fill(0xa5);
        assert!(ask(&bad, "SELECT * FROM users").1.is_some());
    }

    /// Python старше 3.11 кладёт копию в файл; имя файла не остаётся.
    #[test]
    fn an_older_python_reads_the_same() {
        let Some(mut python) = python() else { return };
        if cfg!(windows) {
            return;
        }
        let home = std::env::temp_dir().join(format!("wsos-sql-old-{}", std::process::id()));
        std::fs::create_dir_all(&home).unwrap();
        let script = include_str!("sql.py").replace("hasattr(db, \"deserialize\")", "False");
        assert!(script.contains("if False:"));
        let path = home.join("made.db");
        let made = "import sqlite3, sys; d = sqlite3.connect(sys.argv[1]); d.execute('CREATE TABLE t AS SELECT 7 k'); d.commit()";
        let status = crate::dev::python().unwrap().args(["-I", "-c", made]).arg(&path).status();
        assert!(status.unwrap().success());
        let query = "SELECT k FROM t";
        let input = home.join("input");
        std::fs::write(&input, [query.as_bytes(), &std::fs::read(&path).unwrap()].concat()).unwrap();
        let out = python
            .env("TMPDIR", &home)
            .args(["-I", "-c", &script, &query.len().to_string(), "5", "100"])
            .stdin(std::fs::File::open(&input).unwrap())
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(out.stdout, b"k\n7\n");
        assert_eq!(std::fs::read_dir(&home).unwrap().count(), 2, "a copy stays");
        std::fs::remove_dir_all(&home).unwrap();
    }
}
