//! Список, выгрузка и загрузка `/files` с консоли (`files list`, `export`,
//! `import`) — для копий: файлы неизменяемы, поэтому приёмник сверяет список и
//! забирает только новые (`tools/files-backup.py`).
//!
//! Каталог читается порциями: каждый файл в выгрузке целый (место занято, пока
//! его читают), но весь список — не один момент времени.

use super::{CHUNK, EIO, Reader, Writer, chunks_per_read, commit, mkdir, mounted, with};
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
/// Путь с областью и файл (`None` — каталог).
type Name = (String, Option<Arc<File>>);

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

/// Следующие имена после `after`.
fn names(after: &str) -> Result<Vec<Name>, Failure> {
    let list = with(|s| {
        let mut walk = s.store.walk(after).ok()?;
        let mut list = Vec::new();
        while list.len() < BATCH && walk.step() {
            let file = match walk.node()? {
                Node::File(f) => Some(f.clone()),
                Node::Dir => None,
            };
            list.push((String::from(walk.path()), file));
        }
        Some(list)
    });
    // Без памяти список был бы короче, а выгрузка — без части файлов.
    list.ok().flatten().ok_or_else(|| (true, String::from("no memory for the names")))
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
        let batch = names(&after)?;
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

/// Файлы выгрузки, которые прочлись не целиком: на месте нечитаемого в архиве
/// нули. Один такой файл не лишает копии всех остальных, но выгрузка
/// кончается ошибкой с их именами.
#[derive(Default)]
pub struct Damaged {
    names: Vec<String>,
    count: u64,
}

impl Damaged {
    pub const ZEROS: &str = "have zeros in place of the lost data";
    pub const LEFT_OUT: &str = "are not in it";
    /// Имён в сообщении.
    const SHOWN: usize = 20;

    pub fn add(&mut self, path: &str) {
        self.count += 1;
        if self.names.len() < Self::SHOWN {
            self.names.push(path.escape_debug().collect());
        }
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Чем кончается выгрузка, архив которой уже отдан: `fate` — что в нём на
    /// месте повреждённых файлов.
    pub fn finish(self, fate: &str) -> Result<(), Failure> {
        if self.count == 0 {
            return Ok(());
        }
        let more = match self.count - self.names.len() as u64 {
            0 => String::new(),
            n => format!(" and {n} more"),
        };
        Err((
            true,
            format!(
                "the archive is complete, but {} files are damaged on the disk and {fate}: {}{more}",
                self.count,
                self.names.join(", ")
            ),
        ))
    }
}

/// `n` нулевых байт в архив.
pub async fn zeros(out: &mut impl Sink, mut n: u64) -> Result<(), Failure> {
    let block = crate::storage::empty_block();
    while n > 0 {
        let part = &block[..n.min(block.len() as u64) as usize];
        out.send(part).await.map_err(gone)?;
        n -= part.len() as u64;
    }
    Ok(())
}

/// Архив tar файлов с номером больше `since`. `by_key` — вместо путей имена
/// содержимого ([`key`]), без каталогов: так их хранит приёмник копий. За
/// файлом, который прочёлся не целиком, идёт пустой `КЛЮЧ.damaged`.
pub async fn export(since: u64, by_key: bool, out: &mut impl Sink) -> Result<(), Failure> {
    ready()?;
    let (mut after, mut head) = (String::new(), Vec::new());
    let (mut files, mut bytes) = (0u64, 0u64);
    let mut damaged = Damaged::default();
    loop {
        let batch = names(&after)?;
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
            let (mut at, mut careful, mut lost) = (0, false, 0);
            while at < size {
                let one = CHUNK as u64 - at % CHUNK as u64;
                let step = if careful { one } else { chunks_per_read() };
                match reader.hold(at, step).await {
                    Ok(held) => {
                        for part in held.parts(at) {
                            out.send(part).await.map_err(gone)?;
                            at += part.len() as u64;
                        }
                    }
                    // По одной порции: пропадает только нечитаемая.
                    Err(e) if e == -EIO && !careful => careful = true,
                    Err(e) if e == -EIO => {
                        let n = one.min(size - at);
                        zeros(out, n).await?;
                        at += n;
                        lost += n;
                    }
                    Err(e) => return Err((true, format!("{}: error {e}", entry.path))),
                }
            }
            out.send(&tar::END[..tar::padding(size)])
                .await
                .map_err(gone)?;
            if lost > 0 {
                log!(
                    "files",
                    "ERROR: export: {}: {lost} bytes cannot be read, zeros in their place",
                    entry.path.escape_debug()
                );
                damaged.add(&entry.path);
                if by_key {
                    head.clear();
                    let mark = tar::Entry {
                        path: format!("{}.damaged", entry.path),
                        kind: tar::Kind::File(0),
                        ..entry
                    };
                    tar::header(&mut head, &mark);
                    out.send(&head).await.map_err(gone)?;
                }
            }
            files += 1;
            bytes += size;
        }
    }
    out.send(&tar::END).await.map_err(gone)?;
    let what = format!("export after {since}: {files} files, {} KiB", bytes / 1024);
    log!("files", "{what}");
    crate::audit::record("files", &what);
    damaged.finish(Damaged::ZEROS)
}

/// Загружает архив [`export`] (с путями): файлы добавляются и заменяют
/// одноимённые (кроме таких же), остальные остаются. Программы при этом работают. Оборванный
/// архив и любая другая ошибка оставляют то, что уже принято целиком; ответ
/// говорит, сколько это файлов.
pub async fn import(input: &mut impl crate::release::Source) -> Result<String, String> {
    ready().map_err(|e| e.1)?;
    let mut done = Imported::default();
    if let Err(e) = receive(input, &mut done).await {
        return Err(format!("{e}: {} files are in place", done.files + done.kept));
    }
    let what = format!(
        "import: {} files, {} KiB, {} were in place",
        done.files,
        done.bytes / 1024,
        done.kept
    );
    log!("files", "{what}");
    crate::audit::record("files", &what);
    Ok(format!("{what}\n"))
}

/// Сколько файлов архива уже на месте.
#[derive(Default)]
struct Imported {
    /// Записаны и сохранены.
    files: u64,
    bytes: u64,
    /// Такие же были и до загрузки.
    kept: u64,
}

async fn receive(
    input: &mut impl crate::release::Source,
    done: &mut Imported,
) -> Result<(), String> {
    let mut reader = tar::Reader::new();
    let mut current: Option<(String, Arc<Writer>, u64)> = None;
    let mut buf = alloc::vec![0u8; 64 * 1024];
    loop {
        let n = input.chunk(&mut buf).await?;
        if n == 0 {
            break;
        }
        let mut piece = &buf[..n];
        loop {
            // Файл дописан: следующая запись архива ещё не начата.
            if let Some((path, w, _)) = current.take_if(|(_, _, left)| *left == 0) {
                // Отдельной задачей: брошенный запрос к диску ждал бы на месте.
                crate::executor::detached(async move { w.finish().await.map(drop) })
                    .await
                    .map_err(|e| explain(&path, e))?;
                done.files += 1;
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
                            Ok(()) => {}
                            Err(-17) => match super::lookup(&path) {
                                Ok(super::Found::Dir(_)) => {}
                                _ => {
                                    return Err(format!(
                                        "{}: a directory in the archive, but a file here, remove or rename it first",
                                        path.escape_debug()
                                    ));
                                }
                            },
                            Err(e) => return Err(explain(&path, e)),
                        },
                        // Тот же файл уже на месте (как у rsync, по длине и
                        // времени): второй раз место под него не нужно.
                        tar::Kind::File(size) if same(&path, size, entry.mtime) => done.kept += 1,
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
                    done.bytes += n as u64;
                }
                tar::Event::More | tar::Event::End => break,
            }
        }
    }
    if !reader.finished() {
        return Err(String::from("the archive is cut short"));
    }
    commit().await.map_err(|e| explain("commit", e))
}

fn same(path: &str, size: u64, mtime: u64) -> bool {
    match super::lookup(path) {
        // Данные под сомнением — принять заново.
        Ok(super::Found::File(f)) => f.size == size && seconds(&f) == mtime && super::sure(&f),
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
