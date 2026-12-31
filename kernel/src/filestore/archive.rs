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
        Err((
            true,
            format!(
                "the archive is complete, but {} files are damaged on the disk and {fate}: {}",
                self.count,
                self.shown()
            ),
        ))
    }

    /// Имена через запятую, лишние — числом.
    fn shown(&self) -> String {
        let names = self.names.join(", ");
        match self.count - self.names.len() as u64 {
            0 => names,
            n => format!("{names} and {n} more"),
        }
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

/// Архив tar файлов с номером больше `since`. Номер файл получает в начале
/// записи: меньший может появиться позже большего. `by_key` — вместо путей имена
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
                match reader.hold(at, step, None).await {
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
/// одноимённые (кроме таких же), остальные остаются. Программы при этом
/// работают: файл, который программа записала, пока принимался такой же из
/// архива, остаётся её, и загрузка кончается ошибкой с его именем. Оборванный
/// архив и любая другая ошибка оставляют то, что уже принято целиком; ответ
/// говорит, сколько это файлов архива (повтор имени — ещё один).
pub async fn import(input: &mut impl crate::release::Source) -> Result<String, String> {
    ready().map_err(|e| e.1)?;
    let mut done = Imported::default();
    if let Err(e) = receive(input, &mut done).await {
        return Err(format!("{e}: {} files of the archive are in place", done.files + done.kept));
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
    /// Заменены программой, пока принимались.
    changed: Damaged,
}

/// Файл архива, который принимается.
struct Incoming {
    path: String,
    size: u64,
    /// Сколько ещё не принято.
    left: u64,
    mtime: i64,
    to: Target,
}

enum Target {
    /// Длина и время совпали: сверяется с файлом на месте. Одних их мало — в ту
    /// же секунду под тем же именем могли записать другое.
    Same(Reader),
    New(Arc<Writer>),
    /// Программа заменила файл: остаётся её.
    Skip,
}

impl Incoming {
    fn writer(&self) -> Result<Arc<Writer>, String> {
        let explain = |e| explain(&self.path, e);
        let w = Writer::open(self.path.clone(), true, None).map_err(explain)?;
        w.only_replaced();
        w.set_mtime(self.mtime).map_err(explain)?;
        Ok(w)
    }

    async fn data(&mut self, data: &[u8]) -> Result<(), String> {
        let at = self.size - self.left;
        self.left = self.left.saturating_sub(data.len() as u64);
        if let Target::Same(old) = &self.to {
            if equal(old, at, data).await {
                return Ok(());
            }
            // Начало совпало: оно берётся с места.
            let w = self.writer()?;
            if !current(&self.path, &old.file) {
                self.to = Target::Skip;
                return Ok(());
            }
            let mut from = 0;
            while from < at {
                let held = old.hold(from, (at - from).min(CHUNK as u64), None).await;
                let held = held.map_err(|e| explain(&self.path, e))?;
                let start = from;
                for part in held.parts(start) {
                    let n = (part.len() as u64).min(at - from) as usize;
                    self.append(&w, &part[..n]).await?;
                    from += n as u64;
                }
                if from == start {
                    return Err(explain(&self.path, -5));
                }
            }
            self.to = Target::New(w);
        }
        match &self.to {
            Target::New(w) => self.append(w, data).await,
            _ => Ok(()),
        }
    }

    async fn append(&self, w: &Arc<Writer>, data: &[u8]) -> Result<(), String> {
        match w.write(None, data).await {
            Ok(n) if n == data.len() => Ok(()),
            Ok(_) => Err(explain(&self.path, -5)),
            Err(e) => Err(explain(&self.path, e)),
        }
    }

    /// Принят целиком.
    async fn finish(self, done: &mut Imported) -> Result<(), String> {
        let written = match self.to {
            Target::Same(old) if current(&self.path, &old.file) => {
                done.kept += 1;
                return Ok(());
            }
            Target::Same(_) | Target::Skip => Err(super::ESTALE),
            // Отдельной задачей: брошенный запрос к диску ждал бы на месте.
            Target::New(w) => {
                crate::executor::detached(async move { w.finish().await.map(drop) }).await
            }
        };
        match written {
            Ok(()) => {
                done.files += 1;
                done.bytes += self.size;
            }
            Err(super::ESTALE) => done.changed.add(&self.path),
            Err(e) => return Err(explain(&self.path, e)),
        }
        Ok(())
    }
}

/// Под именем `path` всё ещё файл `file`.
fn current(path: &str, file: &Arc<File>) -> bool {
    matches!(super::lookup(path), Ok(super::Found::File(f)) if Arc::ptr_eq(&f, file))
}

/// Лежит ли в файле с места `at` ровно `data`. Не прочлось — нет: файл
/// запишется заново.
async fn equal(old: &Reader, mut at: u64, mut data: &[u8]) -> bool {
    while !data.is_empty() {
        let Ok(held) = old.hold(at, data.len() as u64, None).await else {
            return false;
        };
        let before = data.len();
        for part in held.parts(at) {
            let n = part.len().min(data.len());
            if part[..n] != data[..n] {
                return false;
            }
            data = &data[n..];
        }
        if data.len() == before {
            return false;
        }
        at += (before - data.len()) as u64;
    }
    true
}

async fn receive(
    input: &mut impl crate::release::Source,
    done: &mut Imported,
) -> Result<(), String> {
    let mut reader = tar::Reader::new();
    let mut incoming: Option<Incoming> = None;
    let mut buf = alloc::vec![0u8; 64 * 1024];
    loop {
        let n = input.chunk(&mut buf).await?;
        if n == 0 {
            break;
        }
        let mut piece = &buf[..n];
        loop {
            // Файл дописан: следующая запись архива ещё не начата.
            if let Some(file) = incoming.take_if(|f| f.left == 0) {
                file.finish(done).await?;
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
                        tar::Kind::File(size) => {
                            let mtime = i64::try_from(entry.mtime).unwrap_or(0);
                            let mut file = Incoming {
                                mtime: mtime.saturating_mul(1_000_000_000),
                                left: size,
                                size,
                                path,
                                to: Target::Skip,
                            };
                            // Тот же файл, возможно, уже на месте: второй раз
                            // место под него не нужно.
                            file.to = match same(&file.path, size, entry.mtime) {
                                Some(f) => Target::Same(Reader::new(f)),
                                None => Target::New(file.writer()?),
                            };
                            incoming = Some(file);
                        }
                        _ => return Err(format!("{}: not a file", path.escape_debug())),
                    }
                }
                tar::Event::Data(data) => {
                    if let Some(file) = &mut incoming {
                        file.data(data).await?;
                    }
                }
                tar::Event::More | tar::Event::End => break,
            }
        }
    }
    if !reader.finished() {
        return Err(String::from("the archive is cut short"));
    }
    commit().await.map_err(|e| explain("commit", e))?;
    if !done.changed.is_empty() {
        return Err(format!(
            "programs replaced {} files during the import, these were left as they are: {}",
            done.changed.count,
            done.changed.shown()
        ));
    }
    Ok(())
}

/// Файл на месте с той же длиной и временем: возможно, тот же.
fn same(path: &str, size: u64, mtime: u64) -> Option<Arc<File>> {
    match super::lookup(path) {
        // Данные под сомнением — принять заново.
        Ok(super::Found::File(f)) if f.size == size && seconds(&f) == mtime && super::sure(&f) => {
            Some(f)
        }
        _ => None,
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
