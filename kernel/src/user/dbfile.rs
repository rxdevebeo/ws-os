//! Системные вызовы над `/db` (`dbstore.rs`).
//!
//! Программа с `db = true` видит `/db` как свой каталог: чтение и запись по
//! любому месту, `fsync`, переименование, удаление открытого файла. Имена
//! разбирает `stored.rs` (общий с `/files`), здесь — сами файлы.
//!
//! Файл `…-shm` (память SQLite, общая для соединений) живёт только в памяти:
//! его отображают, а после перезапуска SQLite собирает его заново из WAL.

use super::budget::Charge;
use super::files::{self, FileKind, O_APPEND, OpenFile};
use super::stored::{self, DIR_MODE, FILE_MODE};
use super::{Thread, changes, pressure};
use crate::dbstore::{self, Found, Handle, Held, MOUNT, Scope};
use crate::fs::{self, MemFile};
use crate::sync::IrqMutex;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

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

const O_CREAT: u64 = 0o100;
const O_EXCL: u64 = 0o200;
const O_TRUNC: u64 = 0o1000;
const O_DSYNC: u32 = 0o10000;
const O_DIRECTORY: u64 = 0o200000;

/// Больше Linux за вызов не передаёт.
const MAX_CALL: u64 = 0x7fff_f000;
/// Одна порция между программой и кэшем страниц.
const STEP: u64 = 256 * 1024;

/// Номера файлов отдельно от `/data` и корня: SQLite различает файлы по
/// `(st_dev, st_ino)`. Бит ниже 2^53 — номер цел и в числах JavaScript.
const INO: u64 = 1 << 48;

const SHM_SUFFIX: &str = "-shm";
/// Файлов `-shm` в одной области `/db`.
const SHM_MAX: usize = 1024;

/// Общая память SQLite по пути внутри хранилища.
static SHM: IrqMutex<BTreeMap<String, Shm>> = IrqMutex::new("db shm", BTreeMap::new());

struct Shm {
    file: Arc<MemFile>,
    /// Имя — в счёте кучи программы, которая открыла его первой.
    _name: Charge,
}

fn shm(path: &str) -> Option<Arc<MemFile>> {
    path.ends_with(SHM_SUFFIX)
        .then(|| SHM.lock().get(path).map(|s| s.file.clone()))
        .flatten()
}

/// Процесс завершился, его файлы и отображения отпущены: память баз, которую
/// больше никто не держит, забывается. SQLite после сбоя всё равно строит её
/// заново из журнала, а записи иначе жили бы до перезагрузки (аудит
/// 2026-12-21, Ф-3).
pub struct Sweep;

impl Drop for Sweep {
    fn drop(&mut self) {
        let gone: Vec<_> = {
            let mut all = SHM.lock();
            all.extract_if(.., |_, s| Arc::strong_count(&s.file) == 1)
                .collect()
        };
        drop(gone);
    }
}

fn shm_ino(path: &str) -> u64 {
    INO << 1 | wsos_store::hash(0, path.as_bytes()) & (INO - 1)
}

/// Путь программы для пути хранилища.
fn outside(path: &str) -> String {
    let rest = path.find('/').map_or("", |i| &path[i..]);
    alloc::format!("{MOUNT}{rest}")
}

async fn open_shm(t: &Thread, path: String, flags: u64, cloexec: bool) -> i64 {
    let found = shm(&path);
    let file = match found {
        Some(_) if flags & O_CREAT != 0 && flags & O_EXCL != 0 => return -EEXIST,
        Some(f) => f,
        None if flags & O_CREAT == 0 => return -ENOENT,
        None => {
            // Каталог должен быть.
            match path.rsplit_once('/').map(|(dir, _)| dbstore::lookup(dir)) {
                Some(Ok(Found::Dir(_))) => {}
                Some(Err(e)) => return e,
                _ => return -ENOTDIR,
            }
            // Имя живёт в куче ядра, пока базу кто-нибудь держит, и бывает до 4 КиБ.
            let Some(charge) = t.proc.heap.charge(2 * path.len() as u64 + 256) else {
                return -ENOMEM;
            };
            let f = match MemFile::new_tmp(t.proc.tmp.clone()) {
                Ok(f) => f,
                Err(e) => return e,
            };
            let mut new = Some(Shm {
                file: f,
                _name: charge,
            });
            // Лишнее освобождается после замка: возврат кучи будит ждущих.
            let mut all = SHM.lock();
            // Предел — на область: одна программа не закрывает базы другим.
            let area = path.find('/').map_or(&path[..], |i| &path[..=i]);
            if all.keys().filter(|k| k.starts_with(area)).count() >= SHM_MAX {
                return -ENOSPC;
            }
            let Some(shm) = all.get(&path).or(new.as_ref()) else {
                return -ENOMEM;
            };
            let file = shm.file.clone();
            if !all.contains_key(&path)
                && let Some(shm) = new.take()
            {
                all.insert(path.clone(), shm);
            }
            file
        }
    };
    if flags & O_TRUNC != 0
        && let Err(e) = file.truncate(0).await
    {
        return e;
    }
    let ino = shm_ino(&path);
    let name = outside(&path);
    files::install_file(&t.proc, FileKind::Mem(file), name, FILE_MODE, ino, flags, cloexec)
}

pub async fn open(t: &Thread, path: String, flags: u64, cloexec: bool) -> i64 {
    if path.ends_with(SHM_SUFFIX) {
        return open_shm(t, path, flags, cloexec).await;
    }
    let writing = flags & 3 != 0;
    let name = outside(&path);
    let create = flags & O_CREAT != 0;
    match dbstore::lookup(&path) {
        Ok(_) if create && flags & O_EXCL != 0 => return -EEXIST,
        Ok(Found::Dir(_)) if writing || create => return -EISDIR,
        Ok(Found::Dir(ino)) => {
            let kind = FileKind::StoreDir(stored::Dir::new(path, true));
            return files::install_file(&t.proc, kind, name, DIR_MODE, ino, flags, cloexec);
        }
        Ok(Found::File(_)) if flags & O_DIRECTORY != 0 => return -ENOTDIR,
        Ok(Found::File(_)) => {}
        Err(e) if e == -ENOENT && create && flags & O_DIRECTORY == 0 => {}
        Err(e) => return e,
    }
    let truncate = writing && flags & O_TRUNC != 0;
    let mut old = None;
    if let Ok(Found::File(f)) = dbstore::lookup(&path) {
        old = Some(f.len);
        if truncate {
            changes::emptied(t, &path, f.len);
            dbstore::shed(f.ino, 0).await;
        }
    }
    match dbstore::open(&path, create, truncate) {
        Ok(h) => {
            if old.is_none() {
                changes::created(t, &path);
            }
            let ino = h.ino | INO;
            files::install_file(&t.proc, FileKind::Db(h), name, FILE_MODE, ino, flags, cloexec)
        }
        Err(e) => e,
    }
}

/// `(st_mode, ino, size, метки)` пути.
pub fn stat(path: &str) -> Result<(u32, u64, u64, fs::Times), i64> {
    if let Some(m) = shm(path) {
        return Ok((FILE_MODE, shm_ino(path), m.len(), m.times()));
    }
    Ok(match dbstore::lookup(path)? {
        Found::Dir(ino) => (DIR_MODE, ino, 4096, fs::Times::default()),
        Found::File(f) => (FILE_MODE, f.ino | INO, f.len, fs::Times::at(f.mtime)),
    })
}

/// Длина и метки открытого файла.
pub fn open_stat(h: &Handle) -> (u64, fs::Times) {
    h.stat().map_or((0, fs::Times::default()), |s| {
        (s.len, fs::Times::at(s.mtime))
    })
}

pub fn unlink(path: &str, dir: bool) -> i64 {
    if !dir && path.ends_with(SHM_SUFFIX) {
        // Освобождается после замка: возврат кучи будит ждущих.
        let gone = SHM.lock().remove(path);
        return match gone {
            Some(_) => 0,
            None => -ENOENT,
        };
    }
    dbstore::remove(path, dir).err().unwrap_or(0)
}

pub fn rename(from: &str, to: &str, replace: bool) -> i64 {
    if from.ends_with(SHM_SUFFIX) || to.ends_with(SHM_SUFFIX) {
        return -EACCES;
    }
    dbstore::rename(from, to, replace).err().unwrap_or(0)
}

pub async fn truncate_path(path: &str, len: u64) -> i64 {
    if let Some(m) = shm(path) {
        return m.truncate(len).await.err().unwrap_or(0);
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
    if at.is_none() {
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

/// `sync`: всё хранилище; об ошибке этот вызов не сообщает.
pub async fn sync_all(t: &Thread) {
    let _wait = pressure::Wait::new(&t.proc.cpu.pressure.disk);
    let _ = dbstore::commit(Scope::All).await;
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
