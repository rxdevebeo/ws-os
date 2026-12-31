//! Системные вызовы над `/db` (`dbstore.rs`).
//!
//! Программа с `db = true` видит `/db` как свой каталог: чтение и запись по
//! любому месту, `fsync`, переименование, удаление открытого файла. Имена
//! разбирает `stored.rs` (общий с `/files`), здесь — сами файлы.
//!
//! Файл `…-shm` (память SQLite, общая для соединений) живёт только в памяти:
//! его отображают, а после перезапуска SQLite собирает его заново из WAL.

use super::budget::Charge;
use super::files::{self, FileKind, O_APPEND, OpenFile, Slot};
use super::stored::{self, DIR_MODE, FILE_MODE, Place};
use super::{Thread, changes, pressure};
use crate::dbstore::{self, Found, Handle, Held, SHM_INO, Scope};
use crate::fs::{self, MemFile};
use crate::sync::IrqMutex;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

const ENOENT: i64 = 2;
const EBADF: i64 = 9;
const ENOMEM: i64 = 12;
const EACCES: i64 = 13;
const EFAULT: i64 = 14;
const EEXIST: i64 = 17;
const ENOTDIR: i64 = 20;
const EISDIR: i64 = 21;
const EINVAL: i64 = 22;
const ENOSPC: i64 = 28;
const ENOTEMPTY: i64 = 39;

const O_CREAT: u64 = 0o100;
const O_EXCL: u64 = 0o200;
const O_TRUNC: u64 = 0o1000;
const O_DSYNC: u32 = 0o10000;
const O_DIRECTORY: u64 = 0o200000;

/// Больше Linux за вызов не передаёт.
const MAX_CALL: u64 = 0x7fff_f000;
/// Одна порция между программой и кэшем страниц.
const STEP: u64 = 256 * 1024;

const SHM_SUFFIX: &str = "-shm";
/// Файлов `-shm` в одной области `/db`.
const SHM_MAX: usize = 1024;

/// Файл общей памяти SQLite.
#[derive(Clone)]
struct Shm {
    file: Arc<MemFile>,
    ino: u64,
    /// Чья она: область внутри хранилища.
    area: Arc<str>,
    /// Имя — в счёте кучи программы, которая открыла его первой.
    _name: Arc<Charge>,
}

/// Общая память SQLite: номер каталога, имя в нём. По пути её нашли бы и
/// после переноса каталога — на прежнем месте.
static SHM: IrqMutex<BTreeMap<u64, BTreeMap<String, Shm>>> = IrqMutex::new("db shm", BTreeMap::new());

/// Каталог и имя в нём; ошибка — каталога нет.
fn split(path: &str) -> Result<(u64, &str), i64> {
    let (dir, name) = path.rsplit_once('/').ok_or(-ENOTDIR)?;
    match dbstore::lookup(dir)? {
        Found::Dir(id) => Ok((id, name)),
        Found::File(_) => Err(-ENOTDIR),
    }
}

fn shm(path: &str) -> Option<Shm> {
    if !path.ends_with(SHM_SUFFIX) {
        return None;
    }
    let (dir, name) = split(path).ok()?;
    SHM.lock().get(&dir)?.get(name).cloned()
}

/// Есть ли общая память в каталоге `path`: пустым он не считается.
fn shares(path: &str) -> bool {
    dbstore::dir_id(path).is_some_and(|dir| SHM.lock().contains_key(&dir))
}

/// Это общая память, а не файл `/data` или `/tmp`.
pub fn is_shm(f: &OpenFile) -> bool {
    matches!(f.kind, FileKind::Mem(_)) && f.ino & SHM_INO != 0
}

/// Процесс завершился, его файлы и отображения отпущены: память баз, которую
/// больше никто не держит, забывается. SQLite после сбоя всё равно строит её
/// заново из журнала, а записи иначе жили бы до перезагрузки (аудит
/// 2026-12-21, Ф-3).
pub struct Sweep;

impl Drop for Sweep {
    fn drop(&mut self) {
        let gone: Vec<(String, Shm)> = {
            let mut all = SHM.lock();
            let dirs = all.values_mut();
            let gone = dirs.flat_map(|dir| dir.extract_if(.., |_, s| Arc::strong_count(&s.file) == 1));
            let gone = gone.collect();
            all.retain(|_, dir| !dir.is_empty());
            gone
        };
        drop(gone);
    }
}

async fn open_shm(t: &Thread, path: &str, flags: u64, slot: Slot) -> i64 {
    /// Номер — у каждого файла свой: прежний, удалённый, бывает ещё открыт.
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let (dir, name) = match split(path) {
        Ok(place) => place,
        Err(e) => return e,
    };
    let Shm { file, ino, .. } = match shm(path) {
        Some(_) if flags & O_CREAT != 0 && flags & O_EXCL != 0 => return -EEXIST,
        Some(_) if flags & O_DIRECTORY != 0 => return -ENOTDIR,
        Some(s) => s,
        None if flags & O_CREAT == 0 || flags & O_DIRECTORY != 0 => return -ENOENT,
        None => {
            // Имя живёт в куче ядра, пока базу кто-нибудь держит, и бывает до 4 КиБ.
            let Some(charge) = t.proc.heap.charge(2 * path.len() as u64 + 512) else {
                return -ENOMEM;
            };
            let Some(area) = t.proc.policy.db.clone() else { return -ENOENT };
            let file = match MemFile::new_tmp(t.proc.tmp.clone()) {
                Ok(f) => f,
                Err(e) => return e,
            };
            let ino = SHM_INO | NEXT.fetch_add(1, Ordering::Relaxed);
            file.names.add(FILE_MODE, ino);
            // Лишнее освобождается после замка: возврат кучи будит ждущих.
            let new = Shm { file, ino, area, _name: Arc::new(charge) };
            let mut all = SHM.lock();
            // Сейчас имя всегда новое: создание идёт на CPU 0 и выше не ждёт.
            // Начни оно ждать — память у базы всё равно останется одна на всех.
            let old = all.get(&dir).and_then(|names| names.get(name)).cloned();
            match old {
                Some(_) if flags & O_EXCL != 0 => return -EEXIST,
                Some(s) => s,
                None => {
                    // Предел — на область: одна программа не закрывает базы другим.
                    let own = all.values().flat_map(|dir| dir.values()).filter(|s| s.area == new.area);
                    if own.count() >= SHM_MAX {
                        return -ENOSPC;
                    }
                    all.entry(dir).or_default().insert(name.into(), new.clone());
                    new.clone()
                }
            }
        }
    };
    if flags & O_TRUNC != 0
        && let Err(e) = file.truncate(0).await
    {
        return e;
    }
    slot.fill(FileKind::Mem(file), FILE_MODE, ino, dir, flags)
}

/// Открывает файл; номер дескриптора под него уже занят.
pub async fn open(t: &Thread, p: Place, flags: u64, slot: Slot) -> i64 {
    let path = p.inner();
    let found = dbstore::lookup(path);
    if path.ends_with(SHM_SUFFIX) && !matches!(found, Ok(Found::Dir(_))) {
        return open_shm(t, path, flags, slot).await;
    }
    let writing = flags & 3 != 0;
    let create = flags & O_CREAT != 0;
    let truncate = writing && flags & O_TRUNC != 0;
    let mut old = None;
    match found {
        Ok(_) if create && flags & O_EXCL != 0 => return -EEXIST,
        Ok(Found::Dir(_)) if writing || create => return -EISDIR,
        Ok(Found::Dir(id)) => {
            let kind = FileKind::StoreDir(stored::Dir::new(id, path.into(), true));
            return slot.fill(kind, DIR_MODE, dbstore::dir_ino(id), 0, flags);
        }
        Ok(Found::File(_)) if flags & O_DIRECTORY != 0 => return -ENOTDIR,
        Ok(Found::File(f)) => {
            old = Some(f.len);
            if truncate {
                changes::emptied(t, path, f.len);
                dbstore::shed(f.ino, 0).await;
            }
        }
        Err(e) if e == -ENOENT && create && flags & O_DIRECTORY == 0 => {}
        Err(e) => return e,
    }
    match dbstore::open(path, create, truncate) {
        Ok(h) => {
            if old.is_none() {
                changes::created(t, path);
            }
            let ino = dbstore::ino(h.ino);
            slot.fill(FileKind::Db(h), FILE_MODE, ino, p.parent(), flags)
        }
        Err(e) => e,
    }
}

/// `(st_mode, ino, size, метки)` пути.
pub fn stat(path: &str) -> Result<(u32, u64, u64, fs::Times), i64> {
    if let Some(s) = shm(path) {
        return Ok((FILE_MODE, s.ino, s.file.len(), s.file.times()));
    }
    Ok(match dbstore::lookup(path)? {
        Found::Dir(id) => (DIR_MODE, dbstore::dir_ino(id), 4096, fs::Times::default()),
        Found::File(f) => (FILE_MODE, dbstore::ino(f.ino), f.len, fs::Times::at(f.mtime)),
    })
}

/// Длина и метки открытого файла.
pub fn open_stat(h: &Handle) -> (u64, fs::Times) {
    h.stat().map_or((0, fs::Times::default()), |s| {
        (s.len, fs::Times::at(s.mtime))
    })
}

/// Имена общей памяти в каталоге `path` после `after`, по порядку.
fn shared(dir: u64, after: Option<&str>) -> Option<(String, u64)> {
    use core::ops::Bound::{Excluded, Unbounded};
    let all = SHM.lock();
    let from = after.map_or(Unbounded, Excluded);
    let (name, s) = all.get(&dir)?.range::<str, _>((from, Unbounded)).next()?;
    Some((name.clone(), s.ino))
}

/// Следующее имя каталога: (имя, каталог ли, номер узла).
pub fn child(path: &str, after: Option<&str>) -> Option<(String, bool, u64)> {
    let dir = dbstore::dir_id(path)?;
    let file = dbstore::child(dir, after);
    match (shared(dir, after), file) {
        (Some((name, ino)), file) if file.as_ref().is_none_or(|f| name < f.0) => Some((name, false, ino)),
        (_, file) => file,
    }
}

/// Имя каталога под номером `n`, с нуля.
pub fn nth(path: &str, n: usize) -> Option<String> {
    let dir = dbstore::dir_id(path)?;
    let extra: Vec<String> = SHM.lock().get(&dir).map_or_else(Vec::new, |d| d.keys().cloned().collect());
    dbstore::nth(dir, n, &extra)
}

pub fn mkdir(path: &str) -> Result<(), i64> {
    if shm(path).is_some() {
        return Err(-EEXIST);
    }
    dbstore::mkdir(path)
}

pub fn unlink(t: &Thread, path: &str, dir: bool) -> i64 {
    if let Some(s) = shm(path) {
        if dir {
            return -ENOTDIR;
        }
        if let Ok((id, name)) = split(path) {
            let mut all = SHM.lock();
            if let Some(names) = all.get_mut(&id) {
                names.remove(name);
                if names.is_empty() {
                    all.remove(&id);
                }
            }
        }
        s.file.names.remove();
        // Не изменение данных: SQLite строит её заново из журнала.
        return 0;
    }
    if dir && shares(path) {
        return -ENOTEMPTY;
    }
    let len = stat(path).map_or(1, |(_, _, len, _)| len);
    match dbstore::remove(path, dir) {
        Ok(()) => {
            changes::emptied(t, path, len);
            0
        }
        Err(e) => e,
    }
}

pub fn rename(from: &str, to: &str, replace: bool) -> i64 {
    let dir = match stat(from) {
        Ok((mode, ..)) => mode == DIR_MODE,
        Err(e) => return e,
    };
    if shm(to).is_some() {
        return match (replace, dir) {
            (false, _) => -EEXIST,
            (_, true) => -ENOTDIR,
            _ => -EACCES,
        };
    }
    // Каталог переезжает вместе с общей памятью в нём, а сама она — нет.
    if !dir && (from.ends_with(SHM_SUFFIX) || to.ends_with(SHM_SUFFIX)) {
        return -EACCES;
    }
    if dir && replace && from != to && shares(to) {
        return -ENOTEMPTY;
    }
    dbstore::rename(from, to, replace).err().unwrap_or(0)
}

pub async fn truncate_path(path: &str, len: u64) -> i64 {
    if let Some(s) = shm(path) {
        return s.file.truncate(len).await.err().unwrap_or(0);
    }
    match dbstore::open(path, false, false) {
        Ok(h) => truncate(&h, len).await,
        Err(e) => e,
    }
}

pub async fn truncate(h: &Handle, len: u64) -> i64 {
    dbstore::shed(h.ino, len).await;
    h.truncate(len).err().unwrap_or(0)
}

pub fn set_times_path(path: &str, mtime: i64) -> i64 {
    match dbstore::open(path, false, false) {
        Ok(h) => h.set_mtime(mtime),
        // Каталогу и общей памяти метки не нужны.
        Err(_) => return stat(path).err().unwrap_or(0),
    }
    0
}

/// `fallocate`: файл не короче `off + len`; место занимает сама запись, но
/// предел области проверен.
pub fn allocate(h: &Handle, keep: bool, end: u64) -> i64 {
    if keep {
        return 0;
    }
    h.extend(end).err().unwrap_or(0)
}

/// Файл `/db` под `fd`.
fn get(t: &Thread, fd: u64) -> Option<Arc<OpenFile>> {
    files::get(t, fd).filter(|f| matches!(f.kind, FileKind::Db(_)))
}

fn handle(f: &OpenFile) -> Result<&Handle, i64> {
    match &f.kind {
        FileKind::Db(h) => Ok(h),
        _ => Err(-EBADF),
    }
}

/// Читает с места `at` в память программы порциями.
async fn read_at(t: &Thread, h: &Handle, buf: u64, len: u64, at: u64) -> Result<u64, i64> {
    let mut done = 0;
    while done < len {
        let step = async {
            let n = (len - done).min(STEP);
            let held = h.read(at.saturating_add(done), n, Some(&t.proc.cpu)).await?;
            t.proc.io.fetched(held.fetched);
            let mut to = buf.checked_add(done).ok_or(-EFAULT)?;
            let mut space = t.proc.space.lock();
            for part in held.parts() {
                space.write(to, part).map_err(|_| -EFAULT)?;
                to += part.len() as u64;
            }
            Ok::<_, i64>((held.end - held.at, n))
        };
        match step.await {
            Ok((got, n)) => {
                done += got;
                if got < n {
                    break;
                }
            }
            Err(e) if done == 0 => return Err(e),
            Err(_) => break,
        }
    }
    Ok(done)
}

async fn write_at(t: &Thread, h: &Handle, buf: u64, len: u64, at: u64) -> Result<u64, i64> {
    let mut done = 0;
    while done < len {
        let step = async {
            let n = (len - done).min(STEP) as usize;
            let (mut data, _heap) = t.proc.heap.disk_buffer(n).ok_or(-ENOMEM)?;
            let n = data.len();
            let from = buf.checked_add(done).ok_or(-EFAULT)?;
            let copied = t.proc.space.lock().read(from, &mut data);
            copied.map_err(|_| -EFAULT)?;
            let at = at.checked_add(done).ok_or(-EINVAL)?;
            // До записи: она ждёт диск, и выход процесса обрывает её, когда
            // часть данных уже в файле.
            changes::note(t);
            Ok::<_, i64>((h.write(at, &data, Some(&t.proc.cpu)).await? as u64, n as u64))
        };
        match step.await {
            Ok((put, n)) => {
                done += put;
                if put < n {
                    break;
                }
            }
            Err(e) if done == 0 => return Err(e),
            Err(_) => break,
        }
    }
    Ok(done)
}

/// read, write и их варианты: `parts` — куски памяти программы, `at` — место
/// или позиция дескриптора.
async fn transfer(
    t: &mut Thread,
    f: &OpenFile,
    parts: &[(u64, u64)],
    at: Option<u64>,
    write: bool,
) -> Result<u64, i64> {
    f.check_access(write, at.is_some())?;
    if at.is_some_and(|a| a > i64::MAX as u64) {
        return Err(-EINVAL);
    }
    let h = handle(f)?;
    // Сигнал не прерывает: начатый вызов начался бы заново.
    t.sig.shield(true);
    let proc = t.proc.clone();
    let _wait = pressure::Wait::new(&proc.cpu.pressure.disk);
    let flags = f.flags.load(Ordering::Relaxed);
    let append = write && flags & O_APPEND != 0;
    // С общей позицией — по одному; в конец файла — по одному на файл.
    let _turn = match at {
        None => Some(f.turn.lock().await),
        Some(_) => None,
    };
    let _tail = if append {
        Some(h.tail.lock().await)
    } else {
        None
    };
    let start = match at {
        _ if append => h.stat()?.len,
        Some(at) => at,
        None => *f.pos.lock(),
    };
    let mut total = 0u64;
    for &(base, len) in parts {
        let len = len.min(MAX_CALL - total);
        if len == 0 {
            continue;
        }
        let place = start.checked_add(total).ok_or(-EINVAL)?;
        let r = if write {
            write_at(t, h, base, len, place).await
        } else {
            read_at(t, h, base, len, place).await
        };
        match r {
            Ok(n) => {
                total += n;
                if n < len {
                    break;
                }
            }
            Err(e) if total == 0 => return Err(e),
            Err(_) => break,
        }
    }
    // Пустая запись в конец файла позицию не двигает.
    if at.is_none() && total > 0 {
        *f.pos.lock() = start + total;
    }
    if write && total > 0 && flags & O_DSYNC != 0 {
        h.sync().await?;
    }
    Ok(total)
}

/// Что делает вызов с файлом под первым дескриптором.
pub enum Call {
    Read,
    Write,
    Sync,
}

/// Вызов над файлом или каталогом `/db`; `None` — дескриптор не оттуда.
/// `parts` — адрес и длина буфера либо (`vector`) iovec и их число.
pub async fn call(
    t: &mut Thread,
    what: Call,
    fd: u64,
    (buf, n): (u64, u64),
    vector: bool,
    at: Option<u64>,
) -> Option<i64> {
    t.proc.policy.db.as_ref()?;
    if let Call::Sync = what {
        return sync(t, fd).await;
    }
    let f = get(t, fd)?;
    let write = matches!(what, Call::Write);
    let r = if vector {
        match stored::iovecs(t, buf, n) {
            Ok(parts) => transfer(t, &f, &parts, at, write).await,
            Err(e) => Err(e),
        }
    } else {
        transfer(t, &f, &[(buf, n)], at, write).await
    };
    Some(r.map_or_else(|e| e, |n| n as i64))
}

/// fsync: файл и все имена; у каталога — имена.
async fn sync(t: &mut Thread, fd: u64) -> Option<i64> {
    let f = files::get(t, fd)?;
    let scope = match &f.kind {
        FileKind::Db(h) => h.scope(),
        FileKind::StoreDir(d) if d.db => Scope::Names,
        _ => return None,
    };
    t.sig.shield(true);
    let _wait = pressure::Wait::new(&t.proc.cpu.pressure.disk);
    let area = t.proc.policy.db.clone()?;
    Some(dbstore::sync_for(&area, scope).await.err().unwrap_or(0))
}

/// `syncfs`: всё хранилище, если `fd` из него.
pub async fn sync_store(t: &Thread, fd: u64) -> Option<i64> {
    match &files::get(t, fd)?.kind {
        FileKind::Db(_) => {}
        FileKind::StoreDir(d) if d.db => {}
        _ => return None,
    }
    t.sig.shield(true);
    let _wait = pressure::Wait::new(&t.proc.cpu.pressure.disk);
    let area = t.proc.policy.db.clone()?;
    Some(dbstore::sync_for(&area, Scope::All).await.err().unwrap_or(0))
}

/// `sync`: всё хранилище; об ошибке этот вызов не сообщает. Оплата та же, что
/// у `fsync`: иначе массовая запись обходила бы её этим вызовом.
pub async fn sync_all(t: &Thread) {
    let _wait = pressure::Wait::new(&t.proc.cpu.pressure.disk);
    if let Some(area) = t.proc.policy.db.clone() {
        let _ = dbstore::sync_for(&area, Scope::All).await;
    }
}

/// Участвует ли `fd` как файл `/db` в передаче между дескрипторами (sendfile,
/// splice, copy_file_range): есть только sendfile в сокет ([`sending`]),
/// остальное программы копируют через память.
pub fn involved(t: &Thread, fd: u64) -> bool {
    t.proc.policy.db.is_some() && get(t, fd).is_some()
}

/// Файл `/db` под `fd`, если `out` — сокет или канал. Bun шлёт файлы только
/// через sendfile и после отказа обрывает ответ.
pub fn sending(t: &Thread, out: u64, fd: u64) -> Option<Arc<OpenFile>> {
    t.proc.policy.db.as_ref()?;
    let from = get(t, fd)?;
    matches!(files::get(t, out)?.kind, FileKind::Socket(_)).then_some(from)
}

/// Прочитанная порция файла для sendfile.
pub struct Portion {
    held: Held,
    /// Место назвал указатель, а не позиция дескриптора.
    named: Option<u64>,
}

/// Читает до [`STEP`] байт файла `f` с места по указателю `ptr` или с позиции
/// дескриптора.
pub async fn portion(t: &mut Thread, f: &OpenFile, ptr: u64, len: u64) -> Result<Portion, i64> {
    f.check_access(false, ptr != 0)?;
    let named = files::read_offset(t, ptr)?;
    // Общая позиция — за вызовом, пока он ждёт диск.
    let _cursor = match named {
        None => Some(f.turn.lock().await),
        Some(_) => None,
    };
    let at = named.unwrap_or_else(|| *f.pos.lock());
    let _wait = pressure::Wait::new(&t.proc.cpu.pressure.disk);
    let held = handle(f)?.read(at, len.min(STEP), Some(&t.proc.cpu)).await?;
    t.proc.io.fetched(held.fetched);
    Ok(Portion { held, named })
}

impl Portion {
    /// Сокету `to` — сколько возьмёт; настолько же сдвигается место в `f`.
    /// [`stored::MOVING`] — общая позиция уже не у этой порции.
    pub fn send(&self, t: &Thread, f: &OpenFile, to: &OpenFile, ptr: u64) -> Result<i64, i64> {
        let FileKind::Socket(socket) = &to.kind else {
            return Err(-EINVAL);
        };
        let _cursor = match self.named {
            None => Some(f.turn.try_lock().ok_or(stored::MOVING)?),
            Some(_) => None,
        };
        if self.named.is_none() && *f.pos.lock() != self.held.at {
            return Err(stored::MOVING);
        }
        let n = socket.send_from((self.held.end - self.held.at) as usize, |out, done| {
            let (mut skip, mut n) = (done, 0);
            for part in self.held.parts() {
                let rest = part.get(skip..).unwrap_or(&[]);
                skip = skip.saturating_sub(part.len());
                let k = rest.len().min(out.len() - n);
                out[n..n + k].copy_from_slice(&rest[..k]);
                n += k;
            }
            Ok(n)
        })?;
        files::advance(t, f, ptr, self.named, n as u64)?;
        Ok(n as i64)
    }
}
