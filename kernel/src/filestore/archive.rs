//! Список, выгрузка и загрузка `/files` с консоли (`files list`, `export`,
//! `import`) — для копий: файлы неизменяемы, поэтому приёмник сверяет список и
//! забирает только новые (`tools/files-backup.py`).
//!
//! Каталог читается порциями: каждый файл в выгрузке целый (место занято, пока
//! его читают), но весь список — не один момент времени.

use super::{Reader, Writer, chunks_per_read, commit, mkdir, mounted, with};
use crate::volume::archive::Sink;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use wsos_files::{File, Node};
use wsos_tar as tar;

/// Имён каталога за одно чтение.
const BATCH: usize = 128;

type Failure = (bool, String);

fn gone(_: ()) -> Failure {
    (true, String::from("the receiver is gone"))
}

fn ready() -> Result<(), Failure> {
    if mounted() {
        Ok(())
    } else {
        Err((false, String::from("the file store is not mounted")))
    }
}

/// Следующие имена после `after`: путь с областью и файл (`None` — каталог).
fn names(after: &str) -> Vec<(String, Option<Arc<File>>)> {
    with(|s| {
        let next = s.store.iter_after(after).take(BATCH);
        next.map(|(p, n)| {
            let file = match n {
                Node::File(f) => Some(f.clone()),
                Node::Dir => None,
            };
            (String::from(p), file)
        })
        .collect()
    })
    .unwrap_or_default()
}

/// Имя содержимого: номер файла, хеш таблицы сумм и длина.
fn key(f: &File) -> String {
    format!("{:x}-{:x}-{:x}", f.id, f.sums, f.size)
}

fn seconds(f: &File) -> u64 {
    f.mtime.div_euclid(1_000_000_000).max(0) as u64
}

/// Имя в строке списка: управляющие знаки, пробел и `%` — как `%XX`.
fn quoted(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for c in path.chars() {
        if c.is_ascii_control() || c == ' ' || c == '%' {
            let _ = write!(out, "%{:02X}", c as u32);
        } else {
            out.push(c);
        }
    }
    out
}

/// Строка на имя: `КЛЮЧ ДЛИНА ВРЕМЯ ПУТЬ`, у каталога — `dir 0 0 ПУТЬ`. Последняя
/// строка — `end ЧИСЛО`: по ней видно, что список не оборван.
pub async fn list(out: &mut impl Sink) -> Result<(), Failure> {
    ready()?;
    let (mut after, mut total) = (String::new(), 0u64);
    loop {
        let batch = names(&after);
        let Some((last, _)) = batch.last() else {
            break;
        };
        after = last.clone();
        let mut text = String::new();
        for (path, file) in &batch {
            let path = quoted(path);
            let _ = match file {
                Some(f) => writeln!(text, "{} {} {} {path}", key(f), f.size, seconds(f)),
                None => writeln!(text, "dir 0 0 {path}"),
            };
        }
        total += batch.len() as u64;
        out.send(text.as_bytes()).await.map_err(gone)?;
    }
    let end = format!("end {total}\n");
    out.send(end.as_bytes()).await.map_err(gone)
}

/// Архив tar файлов с номером больше `since`. `by_key` — вместо путей имена
/// содержимого ([`key`]), без каталогов: так их хранит приёмник копий.
pub async fn export(since: u64, by_key: bool, out: &mut impl Sink) -> Result<(), Failure> {
    ready()?;
    let (mut after, mut head) = (String::new(), Vec::new());
    let (mut files, mut bytes) = (0u64, 0u64);
    loop {
        let batch = names(&after);
        let Some((last, _)) = batch.last() else {
            break;
        };
        after = last.clone();
        for (path, file) in batch {
            let entry = match &file {
                Some(f) if f.id <= since => continue,
                Some(f) => tar::Entry {
                    path: if by_key { key(f) } else { path },
                    mode: 0o644,
                    mtime: seconds(f),
                    kind: tar::Kind::File(f.size),
                },
                None if by_key => continue,
                None => tar::Entry {
                    path,
                    mode: 0o755,
                    mtime: 0,
                    kind: tar::Kind::Dir,
                },
            };
            head.clear();
            tar::header(&mut head, &entry);
            out.send(&head).await.map_err(gone)?;
            let Some(file) = file else {
                continue;
            };
            let size = file.size;
            let reader = Reader::new(file);
            let mut at = 0;
            while at < size {
                let held = reader
                    .hold(at, chunks_per_read())
                    .await
                    .map_err(|e| (true, format!("{}: error {e}", entry.path)))?;
                for part in held.parts(at) {
                    out.send(part).await.map_err(gone)?;
                    at += part.len() as u64;
                }
            }
            out.send(&tar::END[..tar::padding(size)])
                .await
                .map_err(gone)?;
            files += 1;
            bytes += size;
        }
    }
    out.send(&tar::END).await.map_err(gone)?;
    let what = format!("export after {since}: {files} files, {} KiB", bytes / 1024);
    log!("files", "{what}");
    crate::audit::record("files", &what);
    Ok(())
}

/// Загружает архив [`export`] (с путями): файлы добавляются и заменяют
/// одноимённые (кроме таких же), остальные остаются. Программы при этом работают. Оборванный
/// архив оставляет то, что уже принято целиком.
pub async fn import(input: &mut impl crate::release::Source) -> Result<String, String> {
    ready().map_err(|e| e.1)?;
    let mut reader = tar::Reader::new();
    let mut current: Option<(String, Arc<Writer>, u64)> = None;
    let mut buf = alloc::vec![0u8; 64 * 1024];
    let (mut files, mut bytes, mut kept) = (0u64, 0u64, 0u64);
    loop {
        let n = input.chunk(&mut buf).await?;
        if n == 0 {
            break;
        }
        let mut piece = &buf[..n];
        loop {
            // Файл дописан: следующая запись архива ещё не начата.
            if let Some((path, w, _)) = current.take_if(|(_, _, left)| *left == 0) {
                w.finish().await.map_err(|e| explain(&path, e))?;
                files += 1;
            }
            match reader
                .next(&mut piece)
                .map_err(|e| format!("bad archive: {}", e.0))?
            {
                tar::Event::Entry(entry) => {
                    let path = entry.path;
                    match entry.kind {
                        tar::Kind::Dir if !path.contains('/') => {}
                        tar::Kind::Dir => match mkdir(&path) {
                            Ok(()) | Err(-17) => {}
                            Err(e) => return Err(explain(&path, e)),
                        },
                        // Тот же файл уже на месте (как у rsync, по длине и
                        // времени): второй раз место под него не нужно.
                        tar::Kind::File(size) if same(&path, size, entry.mtime) => kept += 1,
                        tar::Kind::File(size) => {
                            let w = Writer::open(path.clone(), true, None)
                                .map_err(|e| explain(&path, e))?;
                            let mtime = i64::try_from(entry.mtime).unwrap_or(0);
                            w.set_mtime(mtime.saturating_mul(1_000_000_000))
                                .map_err(|e| explain(&path, e))?;
                            current = Some((path, w, size));
                        }
                        _ => return Err(format!("{}: not a file", path.escape_debug())),
                    }
                }
                tar::Event::Data(data) => {
                    let Some((path, w, left)) = &mut current else {
                        continue;
                    };
                    let n = w.write(None, data).await.map_err(|e| explain(path, e))?;
                    if n != data.len() {
                        return Err(explain(path, -5));
                    }
                    *left = left.saturating_sub(n as u64);
                    bytes += n as u64;
                }
                tar::Event::More | tar::Event::End => break,
            }
        }
    }
    if !reader.finished() {
        return Err(format!(
            "the archive is cut short: {files} files are in place"
        ));
    }
    commit().await.map_err(|e| explain("commit", e))?;
    let what = format!(
        "import: {files} files, {} KiB, {kept} were in place",
        bytes / 1024
    );
    log!("files", "{what}");
    crate::audit::record("files", &what);
    Ok(format!("{what}\n"))
}

fn same(path: &str, size: u64, mtime: u64) -> bool {
    match super::lookup(path) {
        Ok(super::Found::File(f)) => f.size == size && seconds(&f) == mtime,
        _ => false,
    }
}

fn explain(path: &str, e: i64) -> String {
    let path = path.escape_debug();
    match e {
        -28 => format!("{path}: no space (the disk or files_mib, files_count of the program)"),
        -5 => format!("{path}: disk error, or no program with files = true owns this area"),
        e => format!("{path}: error {e}"),
    }
}
