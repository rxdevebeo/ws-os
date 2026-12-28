//! `wsos data`: что лежит в `/data` программы — каталоги, файлы и таблицы
//! SQLite. Только чтение.
//!
//! Файл читается из снимка, сделанного на время команды, а не из-под
//! работающей программы: иначе база и её `-wal` были бы из разных мгновений.
//! Сервер записывает каждое чтение в журнал аудита вместе с ключом.

use crate::console::{Console, console_word};
use crate::sqlite::{self, Bytes, Cell, Db};
use std::fmt::Write as _;
use std::io::{IsTerminal as _, Write as _};

/// Больше — в память не берём: копия и настоящий sqlite3.
const MAX: u64 = 1 << 30;
/// Ячейка в списке строк, знаков; строка по `--row` — целиком.
const SHORT: usize = 80;

pub struct Options<'a> {
    pub table: Option<&'a str>,
    pub row: Option<i64>,
    pub rows: usize,
    pub snapshot: Option<&'a str>,
}

/// Снимок команды; свой уходит вместе с ней и при ошибке.
struct Snapshot<'a> {
    console: &'a Console,
    name: String,
    own: bool,
}

impl<'a> Snapshot<'a> {
    fn take(console: &'a Console, given: Option<&str>) -> Result<Snapshot<'a>, String> {
        if let Some(name) = given {
            let name = console_word("--snapshot", name)?.into();
            return Ok(Snapshot { console, name, own: false });
        }
        let name = format!("view-{}", crate::bundle::hex(&crate::openssh::random::<6>()?));
        console.output(&["volume", "snapshot", &name])?;
        Ok(Snapshot { console, name, own: true })
    }

    fn get(&self, path: &str) -> Result<Vec<u8>, String> {
        self.console.bytes(&["volume", "get", path, &self.name])
    }
}

impl Drop for Snapshot<'_> {
    fn drop(&mut self) {
        if self.own
            && let Err(e) = self.console.output(&["volume", "drop", &self.name])
        {
            eprintln!("wsos: the snapshot {} stays: {e}", self.name);
            eprintln!("wsos: ssh HOST volume drop {}", self.name);
        }
    }
}

/// Одна строка `volume ls`: права, размер или вид, имя.
fn entry(line: &str) -> Option<(&str, &str)> {
    let (_, rest) = line.split_once(' ')?;
    let rest = rest.trim_start();
    match rest.strip_prefix("link -> ") {
        Some(_) => Some(("link", rest)),
        None => rest.split_once(' '),
    }
}

/// Что лежит по пути в `/data`.
enum Found {
    /// Не файл: ответ `volume ls`.
    List(String),
    /// Файл и, если он база, его журналы.
    File([Vec<u8>; 3]),
}

fn find(console: &Console, program: &str, path: &str, given: Option<&str>, max: u64) -> Result<Found, String> {
    let program = console_word("PROGRAM", program)?;
    let path = inside(path);
    let mut full = format!(".apps/{program}");
    if !path.is_empty() {
        let _ = write!(full, "/{}", console_word("PATH", path)?);
    }
    let mut ls = vec!["volume", "ls", &full];
    ls.extend(given.map(|name| console_word("--snapshot", name)).transpose()?);
    let list = console.output(&ls)?;
    // У файла `volume ls` отвечает одной строкой с его именем.
    let name = path.rsplit('/').next().unwrap_or_default();
    let size = match list.lines().map(entry).collect::<Vec<_>>()[..] {
        [Some((size, n))] if n == name && !path.is_empty() => size.parse::<u64>().ok(),
        _ => None,
    };
    let Some(size) = size else {
        return Ok(Found::List(list));
    };
    if size > max {
        return Err(format!(
            "{path}: {} MiB is too much to look at: take a copy, ssh HOST volume get {full} > FILE",
            size >> 20
        ));
    }
    let snapshot = Snapshot::take(console, given)?;
    let file = snapshot.get(&full)?;
    if !file.starts_with(sqlite::MAGIC) {
        return Ok(Found::File([file, Vec::new(), Vec::new()]));
    }
    // Соседние файлы: `-wal` дописан к базе, `-journal` её откатывает.
    let dir = full.rsplit_once('/').map_or("", |x| x.0);
    let list = console.output(&["volume", "ls", dir, &snapshot.name])?;
    let near = |tail: &str| {
        let file = format!("{name}{tail}");
        let found = list.lines().filter_map(entry).any(|e| e.1 == file && e.0 != "0");
        let file = found.then(|| snapshot.get(&format!("{full}{tail}"))).transpose();
        file.map(Option::unwrap_or_default)
    };
    let (wal, journal) = (near("-wal")?, near("-journal")?);
    Ok(Found::File([file, wal, journal]))
}

/// Путь — как его видит программа: `/data/app.db` или `app.db`.
fn inside(path: &str) -> &str {
    path.strip_prefix("/data").unwrap_or(path).trim_matches('/')
}

/// База SQLite программы из снимка одним файлом: журнал уже применён.
pub fn database(console: &Console, program: &str, path: &str, snapshot: Option<&str>) -> Result<Vec<u8>, String> {
    match find(console, program, path, snapshot, MAX)? {
        Found::File(parts) if parts[0].starts_with(sqlite::MAGIC) => {
            let [file, wal, journal] = parts.each_ref().map(|b| Bytes::Memory(b));
            Db::open(file, wal, journal)?.flat(MAX)
        }
        _ => Err(format!("{path}: not an SQLite database (see wsos data HOST {program})")),
    }
}

/// Программы, у которых есть `/data`.
pub fn programs(console: &Console) -> Result<Vec<String>, String> {
    let list = console.output(&["volume", "ls", ".apps"])?;
    Ok(list.lines().filter_map(entry).map(|e| e.1.to_string()).collect())
}

/// Больше страница не покажет, только отдаст файлом.
const TEXT: usize = 1 << 20;

pub struct TableInfo {
    pub name: String,
    pub rows: Option<String>,
    pub columns: Vec<String>,
}

/// Содержимое `/data` для страницы `wsos ui`.
pub enum Look {
    /// Размер, `dir` или `link` — и имя.
    List(Vec<(String, String)>),
    Tables(Vec<TableInfo>),
    /// Строки таблицы: ячейки — через табуляцию, первой — имена столбцов.
    Rows(String),
    Text(String),
    /// Не текст или слишком длинный: размер.
    Binary(usize),
}

pub fn look(console: &Console, program: &str, path: &str, table: Option<&str>, max: u64) -> Result<Look, String> {
    let [file, wal, journal] = match find(console, program, path, None, max)? {
        Found::List(list) => {
            let entries = list.lines().filter_map(entry);
            return Ok(Look::List(entries.map(|(what, name)| (what.into(), name.into())).collect()));
        }
        Found::File(parts) => parts,
    };
    if file.starts_with(sqlite::MAGIC) {
        let db = Db::open(Bytes::Memory(&file), Bytes::Memory(&wal), Bytes::Memory(&journal))?;
        if table.is_some() {
            return show(&db, &Options { table, row: None, rows: 100, snapshot: None }).map(Look::Rows);
        }
        let info = |t: &sqlite::Table| TableInfo {
            name: t.name.clone(),
            rows: db.count(t).ok().map(|n| n.to_string()),
            columns: t.columns().unwrap_or_default(),
        };
        return Ok(Look::Tables(db.tables()?.iter().map(info).collect()));
    }
    if table.is_some() {
        return Err(format!("{path}: not an SQLite database"));
    }
    Ok(match std::str::from_utf8(&file) {
        Ok(text) if file.len() <= TEXT && !text.contains('\0') => Look::Text(seen(text, true)),
        _ => Look::Binary(file.len()),
    })
}

/// Файл как есть; у базы SQLite журнал уже применён.
pub fn bytes(console: &Console, program: &str, path: &str, max: u64) -> Result<Vec<u8>, String> {
    match find(console, program, path, None, max)? {
        Found::List(_) => Err(format!("{path}: not a file")),
        Found::File(parts) if parts[0].starts_with(sqlite::MAGIC) => {
            let [file, wal, journal] = parts.each_ref().map(|b| Bytes::Memory(b));
            Db::open(file, wal, journal)?.flat(max)
        }
        Found::File([file, ..]) => Ok(file),
    }
}

pub fn data(host: &str, words: &[&str], o: &Options) -> Result<(), String> {
    let console = Console::new(host);
    let (program, path) = match *words {
        [] => {
            println!("programs with /data:");
            for name in programs(&console)? {
                println!("  {name}");
            }
            println!("look inside: wsos data HOST PROGRAM [PATH]");
            return Ok(());
        }
        [program] => (program, ""),
        [program, path] => (program, path),
        _ => return Err("expected HOST [PROGRAM [PATH]]".into()),
    };
    let parts = match find(&console, program, path, o.snapshot, MAX)? {
        Found::List(list) => {
            println!("{list}");
            return Ok(());
        }
        Found::File(parts) => parts,
    };
    let path = inside(path);
    if parts[0].starts_with(sqlite::MAGIC) {
        let [file, wal, journal] = parts.each_ref().map(|b| Bytes::Memory(b));
        let db = Db::open(file, wal, journal)?;
        print!("{}", show(&db, o)?);
        if o.table.is_none() {
            print!("{}", space(&db, parts[1].len() as u64)?);
        }
        return Ok(());
    }
    let [file, ..] = parts;
    if o.table.is_some() {
        return Err(format!("{path}: not an SQLite database"));
    }
    let mut out = std::io::stdout();
    let written = if !out.is_terminal() {
        out.write_all(&file)
    } else {
        match std::str::from_utf8(&file) {
            Ok(text) if !text.contains('\0') => out.write_all(seen(text, true).as_bytes()),
            _ => return Err(format!("{path}: {} bytes, not text: wsos data … > FILE", file.len())),
        }
    };
    written.map_err(|e| e.to_string())
}

/// Текст программы — на экран: без управляющих знаков, которые понял бы терминал.
pub fn seen(text: &str, lines: bool) -> String {
    let mut out = String::new();
    for c in text.chars() {
        let turns = matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
        if lines && matches!(c, '\n' | '\t') || !c.is_control() && !turns {
            out.push(c);
        } else {
            out.extend(c.escape_default());
        }
    }
    out
}

fn cell(c: &Cell, max: usize) -> String {
    let cut = |text: String| {
        let n = text.chars().count();
        if n <= max {
            return text;
        }
        let head: String = text.chars().take(max).collect();
        format!("{head}… ({n} characters)")
    };
    match c {
        Cell::Null => "NULL".into(),
        Cell::Absent => "(default)".into(),
        Cell::Int(n) => n.to_string(),
        Cell::Real(x) => format!("{x:?}"),
        Cell::Text(t) => seen(&cut(t.clone()), false),
        Cell::Blob(b) => format!("x'{}'", cut(crate::bundle::hex(b))),
    }
}

fn amount(bytes: u64) -> String {
    if bytes < 10 << 20 { format!("{} KiB", bytes.div_ceil(1024)) } else { format!("{} MiB", bytes >> 20) }
}

/// Сколько памяти держит база: `/data` лежит в ней целиком, вместе со
/// свободными страницами и журналом.
fn space(db: &Db, wal: u64) -> Result<String, String> {
    let s = db.space()?;
    let (size, free) = (amount(s.size), amount(s.free));
    Ok(format!("in memory: {size}, free pages {free}, -wal {} (auto_vacuum: {})\n", amount(wal), s.vacuum))
}

/// Таблицы базы, строки таблицы или одна строка целиком.
fn show(db: &Db, o: &Options) -> Result<String, String> {
    let tables = db.tables()?;
    let mut out = String::new();
    let Some(name) = o.table else {
        for t in &tables {
            let rows = db.count(t).map_or_else(|_| "?".into(), |n| n.to_string());
            let columns = t.columns().map_or_else(|_| "?".into(), |c| c.join(", "));
            let _ = writeln!(out, "{:<24} {rows:>9} rows  {}", seen(&t.name, false), seen(&columns, false));
        }
        out.push_str(if tables.is_empty() { "no tables\n" } else { "rows: --table NAME [--rows N | --row ROWID]\n" });
        return Ok(out);
    };
    let t = tables.iter().find(|t| t.name.eq_ignore_ascii_case(name));
    let t = t.ok_or_else(|| format!("no table {name}"))?;
    let columns = t.columns()?;
    if let Some(row) = o.row {
        db.rows(t, row, &mut |key, cells| {
            for (name, c) in columns.iter().zip(&cells).filter(|_| key == row) {
                let _ = writeln!(out, "{}: {}", seen(name, false), cell(c, usize::MAX));
            }
            Ok(false)
        })?;
        return if out.is_empty() { Err(format!("{name}: no row {row}")) } else { Ok(out) };
    }
    let _ = writeln!(out, "rowid\t{}", seen(&columns.join("\u{1}"), false).replace("\\u{1}", "\t"));
    let mut left = o.rows;
    db.rows(t, i64::MIN, &mut |key, cells| {
        if left == 0 {
            out.push_str("… more: --rows N or --row ROWID\n");
            return Ok(false);
        }
        left -= 1;
        let cells: Vec<String> = cells.iter().map(|c| cell(c, SHORT)).collect();
        let _ = writeln!(out, "{key}\t{}", cells.join("\t"));
        Ok(true)
    })?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn listing_lines() {
        assert_eq!(entry("0600         4096 app.db"), Some(("4096", "app.db")));
        assert_eq!(entry("0755          dir my files"), Some(("dir", "my files")));
        assert_eq!(entry("0777  link -> /x l").unwrap().0, "link");
    }

    #[test]
    fn foreign_text_is_safe_to_show() {
        assert_eq!(seen("a\u{1b}[2J\tя\n", false), "a\\u{1b}[2J\\tя\\n");
        assert_eq!(seen("a\tb\n\u{202e}", true), "a\tb\n\\u{202e}");
        assert_eq!(cell(&Cell::Text("abcdef".into()), 3), "abc… (6 characters)");
        assert_eq!(cell(&Cell::Blob(vec![1, 255]), 80), "x'01ff'");
    }

    /// Настоящие базы от `python3`: сверка с тем, что положено, и та же база с
    /// испорченными байтами — без паники.
    #[test]
    fn real_databases() {
        let dir = std::env::temp_dir().join(format!("wsos-sqlite-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let made = std::process::Command::new("python3")
            .args(["-I", "-c", include_str!("../tests/sqlite.py")])
            .arg(&dir)
            .status();
        if !made.is_ok_and(|s| s.success()) {
            eprintln!("skip: no python3 with sqlite3");
            return;
        }
        let options = |table, row| Options { table, row, rows: 2, snapshot: None };
        for name in ["plain", "wal", "utf16", "wide", "vacuum", "journal"] {
            let file = std::fs::read(dir.join(format!("{name}.db"))).unwrap();
            let wal = std::fs::read(dir.join(format!("{name}.db-wal"))).unwrap_or_default();
            assert_eq!(name == "wal", !wal.is_empty(), "{name}");
            let journal = std::fs::read(dir.join(format!("{name}.db-journal"))).unwrap_or_default();
            let journal = Bytes::Memory(&journal);
            let db = Db::open(Bytes::Memory(&file), Bytes::Memory(&wal), journal).unwrap();
            let hour = || Instant::now() + Duration::from_secs(3600);
            let rows = db.check(hour()).unwrap_or_else(|e| panic!("{name}: {e}"));
            let count = |t: &str| rows.get(t).copied();
            assert_eq!([count("users"), count("nokey"), count("keyed")], [Some(5000), Some(2), Some(2067)]);
            assert!(count("sqlite_sequence") == Some(1) && count("seen").is_none(), "{name}: {rows:?}");
            assert!(db.check(Instant::now()).unwrap_err().contains("too long"));
            if name == "journal" {
                // Без журнала в базе — половина записи.
                let half = Db::open(Bytes::Memory(&file), Bytes::NONE, Bytes::NONE);
                assert!(half.and_then(|db| db.check(hour())).is_err());
            }
            let tables = show(&db, &options(None, None)).unwrap();
            assert!(tables.contains("5000 rows  id, name, note, x, late"), "{name}: {tables}");
            let room = db.space().unwrap();
            assert_eq!(room.vacuum, if name == "vacuum" { "full" } else { "none" }, "{name}");
            // `auto_vacuum = FULL` отдаёт свободное сам, у остальных оно остаётся.
            assert_eq!(room.free == 0, name == "vacuum", "{name}: {}", room.free);
            // Файл посреди записи длиннее базы: журнал отката её укорачивает.
            assert!(room.free < room.size && (name == "journal" || room.size >= file.len() as u64), "{name}");
            let said = space(&db, wal.len() as u64).unwrap();
            assert_eq!(said.contains("-wal 0 KiB"), name != "wal", "{name}: {said}");
            let some = show(&db, &options(Some("USERS"), None)).unwrap();
            assert!(some.starts_with("rowid\tid\tname\tnote\tx\tlate\n1\t1\tимя 1\tNULL\t-1.5\t(default)\n2\t"), "{name}: {some}");
            let one = show(&db, &options(Some("users"), Some(4321))).unwrap();
            assert!(one.contains("name: имя 4321\n") && one.contains("late: 7\n"), "{name}: {one}");
            // Запись длиннее страницы — цепочкой, целиком.
            let long = show(&db, &options(Some("users"), Some(5000))).unwrap();
            assert!(long.contains(&"я".repeat(100_000)), "{name}: {} bytes", long.len());
            let big = show(&db, &options(Some("big"), Some(-9_000_000_000))).unwrap();
            assert_eq!(big, "k: -9000000000\nv: x'00ff'\n", "{name}");
            assert!(show(&db, &options(Some("users"), Some(6000))).is_err());
            assert!(show(&db, &options(Some("nokey"), None)).unwrap_err().contains("WITHOUT ROWID"));
            // Оборванный журнал — прежняя транзакция, не мусор.
            if name == "wal" {
                let db = Db::open(Bytes::Memory(&file), Bytes::Memory(&wal[..wal.len() - 100]), Bytes::NONE).unwrap();
                assert!(!show(&db, &options(Some("last"), None)).unwrap().contains("committed last"));
            }
            for i in 0..3000usize {
                let mut bad = file.clone();
                let at = i.wrapping_mul(2_654_435_761) % if i % 2 == 0 { bad.len() } else { 4096 };
                bad[at] ^= 1 << (i % 8) | 0x81;
                // Без журнала: в нём суммы, и порча базы под ним не видна.
                if let Ok(db) = Db::open(Bytes::Memory(&bad), Bytes::NONE, Bytes::NONE) {
                    if i % 40 == 0 {
                        let _ = db.check(hour());
                    }
                    let _ = show(&db, &options(Some("big"), None));
                    let _ = show(&db, &options(Some("users"), Some(77)));
                }
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
