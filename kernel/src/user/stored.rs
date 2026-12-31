//! Системные вызовы над `/files` (`filestore.rs`, этап 17).
//!
//! Программа с `files = true` видит `/files` как свой каталог: в хранилище
//! это каталог её области. Файл пишется подряд и один раз, остальное —
//! `EPERM`; имя появляется при закрытии последнего дескриптора или `fsync`.
//! Открытие существующего файла на запись готовит ему замену: прежний цел,
//! пока новый не закрыт.
//!
//! Пути `/db` (`db = true`) разбираются здесь же, а работает с ними
//! `dbfile.rs`.

use super::files::{self, FileKind, O_APPEND, OpenFile, Slot};
use super::pressure;
use super::{Process, Thread, changes, dbfile};
use crate::dbstore;
use crate::filestore::{self, Found, Held, MOUNT, Reader, Writer};
use crate::fs;
use crate::memory::try_zeroed as buffer;
use crate::sync::IrqMutex;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

const EPERM: i64 = 1;
const ENOENT: i64 = 2;
const EIO: i64 = 5;
const EBADF: i64 = 9;
const ENOMEM: i64 = 12;
const EACCES: i64 = 13;
const EFAULT: i64 = 14;
const EBUSY: i64 = 16;
const EEXIST: i64 = 17;
const EXDEV: i64 = 18;
const ENOTDIR: i64 = 20;
const EISDIR: i64 = 21;
const EINVAL: i64 = 22;

const O_CREAT: u64 = 0o100;
const O_EXCL: u64 = 0o200;
const O_TRUNC: u64 = 0o1000;
const O_DIRECTORY: u64 = 0o200000;

pub const DIR_MODE: u32 = 0o040755;
pub const FILE_MODE: u32 = 0o100644;

/// Порция не в кэше: её не держали. Наружу не выходит ([`reading`]).
pub const NOT_HELD: i64 = i64::MIN + 1;
/// Общую позицию файла ведёт другой вызов: начать сначала. Наружу не выходит.
pub const MOVING: i64 = i64::MIN + 2;

/// Больше этого за раз в кэше не держится: длинное чтение идёт порциями.
const MAX_CALL: u64 = 1 << 20;
/// Больше этого за вызов не пишется, как в Linux.
const MAX_WRITE: u64 = 0x7fff_f000;
/// Одна порция копирования между дескрипторами.
const COPY: u64 = 256 * 1024;

/// Открытый каталог хранилища.
pub struct Dir {
    /// Номер каталога: по пути после переноса лежал бы уже другой.
    id: u64,
    /// Путь внутри хранилища при открытии.
    was: String,
    /// Каталог из `/db`, а не из `/files`.
    pub db: bool,
    /// Место в списке и последнее имя перед ним, отданное `getdents64`.
    pub last: IrqMutex<Option<(u64, String)>>,
}

impl Dir {
    pub fn new(id: u64, was: String, db: bool) -> Self {
        let last = IrqMutex::new("files dir", None);
        Self { id, was, db, last }
    }

    /// Тот же каталог для другого открытия.
    pub fn again(&self) -> Self {
        Self::new(self.id, self.was.clone(), self.db)
    }

    /// Нынешнее место каталога; `None` — его удалили.
    pub fn now(&self) -> Option<Place> {
        let path = match self.db {
            true => dbstore::dir_path(self.id, &self.was),
            false => filestore::dir_path(self.id, &self.was),
        };
        path.map(|path| Place { db: self.db, path })
    }
}

/// Путь, который ведёт в хранилище.
pub struct Place {
    /// `/db`, а не `/files`.
    db: bool,
    /// Путь внутри хранилища.
    path: String,
}

impl Place {
    /// Путь внутри хранилища.
    pub fn inner(&self) -> &str {
        &self.path
    }

    /// Путь программы.
    pub fn name(&self) -> String {
        let mount = if self.db { dbstore::MOUNT } else { MOUNT };
        let rest = self.path.find('/').map_or("", |i| &self.path[i..]);
        alloc::format!("{mount}{rest}")
    }

    /// Номер каталога, в котором лежит имя: по нему файл найдётся и после
    /// переноса.
    pub fn parent(&self) -> u64 {
        let dir = self.path.rsplit_once('/').and_then(|(dir, _)| match self.db {
            true => dbstore::dir_id(dir),
            false => filestore::dir_id(dir),
        });
        dir.unwrap_or(0)
    }
}

/// Место в хранилище, если полный путь `path` ([`files::absolute`]) ведёт в
/// `/files` или `/db`; `follow` — раскрывать ли ссылку в последнем компоненте. `None` — путь обычного дерева.
/// Файл по пути с `/` в конце — `ENOTDIR`, как у `Tree::lookup`.
pub fn place(t: &Thread, path: &str, follow: bool) -> Result<Option<Place>, i64> {
    let place = find(t, path, follow)?;
    if let Some(p) = place.as_ref().filter(|_| fs::wants_dir(path))
        && stat(p).is_ok_and(|(mode, ..)| mode != DIR_MODE)
    {
        return Err(-ENOTDIR);
    }
    Ok(place)
}

fn find(t: &Thread, path: &str, follow: bool) -> Result<Option<Place>, i64> {
    let policy = &t.proc.policy;
    if policy.files.is_none() && policy.db.is_none() {
        return Ok(None);
    }
    let full = fs::normalize("/", path);
    if let Some(inner) = inside(&t.proc, &full) {
        return Ok(Some(inner));
    }
    // Ссылка из выпуска: `public/uploads` → `/files/uploads`.
    for (has, mount) in [
        (policy.files.is_some(), MOUNT),
        (policy.db.is_some(), dbstore::MOUNT),
    ] {
        if has
            && let Some(p) = files::fs_with(t, |tree| tree.enters(&full, mount, follow))?
            && let Some(inner) = inside(&t.proc, &p)
        {
            return Ok(Some(inner));
        }
    }
    Ok(None)
}

/// Ведёт ли полный путь `full` в `/files` или `/db` — то же, что [`find`], для
/// ядра программы: дерево у него уже под замком.
pub fn leads(policy: &crate::apps::Policy, tree: &fs::Look, full: &str, follow: bool) -> bool {
    [
        (policy.files.is_some(), MOUNT),
        (policy.db.is_some(), dbstore::MOUNT),
    ]
    .iter()
    .any(|&(has, mount)| has && tree.enters(full, mount, follow).is_some())
}

/// Путь программы `/files…` или `/db…` → место в хранилище.
fn inside(proc: &Process, full: &str) -> Option<Place> {
    let policy = &proc.policy;
    let files = policy.files.as_ref();
    if let Some(path) = files.and_then(|a| filestore::within(a, full)) {
        return Some(Place { db: false, path });
    }
    let path = dbstore::within(policy.db.as_ref()?, full)?;
    Some(Place { db: true, path })
}

fn is_root(path: &str) -> bool {
    !path.contains('/')
}

fn code(r: Result<(), i64>) -> i64 {
    r.err().unwrap_or(0)
}

/// Открывает файл; номер дескриптора `slot` под него уже занят, и отказать в
/// нём после создания или усечения некому.
pub async fn open(t: &Thread, p: Place, flags: u64, mut slot: Slot) -> i64 {
    if let Err(e) = slot.name(p.name()) {
        return e;
    }
    if p.db {
        return dbfile::open(t, p, flags, slot).await;
    }
    let writing = flags & 3 != 0;
    let parent = p.parent();
    let path = p.path;
    let (kind, ino) = match filestore::lookup(&path) {
        Ok(_) if flags & O_CREAT != 0 && flags & O_EXCL != 0 => return -EEXIST,
        Ok(Found::Dir(_)) if writing || flags & O_CREAT != 0 => return -EISDIR,
        Ok(Found::Dir(id)) => {
            let ino = filestore::dir_ino(id);
            (FileKind::StoreDir(Dir::new(id, path, false)), ino)
        }
        Ok(Found::File(_)) if flags & O_DIRECTORY != 0 => return -ENOTDIR,
        Ok(Found::File(f)) if !writing => {
            if flags & O_TRUNC != 0 {
                return -EPERM;
            }
            let ino = filestore::ino(f.id);
            (FileKind::Stored(Reader::new(f)), ino)
        }
        // Дописать закрытый файл нельзя.
        Ok(Found::File(f))
            if flags & O_APPEND as u64 != 0 && flags & O_TRUNC == 0 && f.size > 0 =>
        {
            return -EPERM;
        }
        Ok(Found::File(f)) => {
            let old = (flags & O_TRUNC == 0).then_some(f.size);
            match Writer::open(path, true, old) {
                Ok(w) => {
                    let ino = filestore::ino(w.id);
                    (FileKind::Draft(w), ino)
                }
                Err(e) => return e,
            }
        }
        Err(e) if e == -ENOENT && flags & O_CREAT != 0 && flags & O_DIRECTORY == 0 => {
            match Writer::open(path, flags & O_EXCL == 0, None) {
                Ok(w) => {
                    let ino = filestore::ino(w.id);
                    (FileKind::Draft(w), ino)
                }
                Err(e) => return e,
            }
        }
        Err(e) => return e,
    };
    // Файл создан или пишется заново.
    if matches!(kind, FileKind::Draft(_)) {
        changes::note(t);
    }
    let mode = match kind {
        FileKind::StoreDir(_) => DIR_MODE,
        _ => FILE_MODE,
    };
    slot.fill(kind, mode, ino, parent, flags)
}

/// `(st_mode, ino, size, метки)` пути.
pub fn stat(p: &Place) -> Result<(u32, u64, u64, fs::Times), i64> {
    if p.db {
        return dbfile::stat(&p.path);
    }
    Ok(match filestore::lookup(&p.path)? {
        Found::Dir(id) => (DIR_MODE, filestore::dir_ino(id), 4096, fs::Times::default()),
        Found::File(f) => (FILE_MODE, filestore::ino(f.id), f.size, fs::Times::at(f.mtime)),
    })
}

/// Длина и метки открытого файла хранилища.
pub fn open_stat(f: &OpenFile) -> Option<(u64, fs::Times)> {
    match &f.kind {
        FileKind::Stored(r) => Some((r.file.size, fs::Times::at(r.file.mtime))),
        FileKind::Draft(w) => {
            let mtime = w
                .done()
                .map(|f| f.mtime)
                .or_else(|| w.mtime())
                .unwrap_or_else(fs::now_ns);
            Some((w.size(), fs::Times::at(mtime)))
        }
        FileKind::StoreDir(_) => Some((4096, fs::Times::default())),
        FileKind::Db(h) => Some(dbfile::open_stat(h)),
        _ => None,
    }
}

/// Имён у открытого файла хранилища: 0 — имя удалили или заняли другим.
pub fn links(f: &OpenFile) -> u32 {
    let named = match &f.kind {
        FileKind::Stored(r) => filestore::has_name(&r.file),
        FileKind::Db(h) => h.stat().is_ok_and(|s| !s.gone),
        _ => true,
    };
    u32::from(named)
}

/// Нынешний путь открытого файла или каталога хранилища: каталог над ним
/// могли перенести. `None` — под прежним именем его больше нет.
pub fn name_now(t: &Thread, f: &OpenFile) -> Option<String> {
    if let FileKind::StoreDir(d) = &f.kind {
        return d.now().map(|p| p.name());
    }
    let Place { db, path } = inside(&t.proc, &f.path)?;
    let (dir, name) = path.rsplit_once('/')?;
    let dir = match db {
        true => dbstore::dir_path(f.dir, dir),
        false => filestore::dir_path(f.dir, dir),
    };
    let now = Place { db, path: alloc::format!("{}/{name}", dir?) };
    let same = match &f.kind {
        FileKind::Stored(r) => filestore::is_named(&now.path, &r.file),
        // Имя появится, когда файл допишут.
        FileKind::Draft(_) => true,
        _ => stat(&now).is_ok_and(|(_, ino, ..)| ino == f.ino),
    };
    same.then(|| now.name())
}

pub fn access(p: &Place, mode: u64) -> i64 {
    match stat(p) {
        Ok((FILE_MODE, ..)) if mode & 1 != 0 => -EACCES,
        Ok(_) => 0,
        Err(e) => e,
    }
}

/// `readlink`: ссылок в хранилище нет.
pub fn readlink(p: &Place) -> i64 {
    stat(p).err().unwrap_or(-EINVAL)
}

/// Ответ вызова `r`; удался — задание изменило данные (`changes`).
fn noted(t: &Thread, r: i64) -> i64 {
    if r == 0 {
        changes::note(t);
    }
    r
}

pub fn mkdir(t: &Thread, p: &Place) -> i64 {
    if is_root(&p.path) {
        return -EEXIST;
    }
    noted(t, code(if p.db {
        dbfile::mkdir(&p.path)
    } else {
        filestore::mkdir(&p.path)
    }))
}

pub fn unlink(t: &Thread, p: &Place, dir: bool) -> i64 {
    if is_root(&p.path) {
        return -EBUSY;
    }
    if p.db {
        return dbfile::unlink(t, &p.path, dir);
    }
    noted(t, code(filestore::remove(&p.path, dir)))
}

/// Перенос; стороны в разных хранилищах — `EXDEV`, программы копируют.
pub fn rename(t: &Thread, from: Option<Place>, to: Option<Place>, noreplace: bool) -> i64 {
    let (Some(from), Some(to)) = (from, to) else {
        return -EXDEV;
    };
    if from.db != to.db {
        return -EXDEV;
    }
    if is_root(&from.path) || is_root(&to.path) {
        return -EBUSY;
    }
    if from.db {
        return noted(t, dbfile::rename(&from.path, &to.path, !noreplace));
    }
    noted(t, code(filestore::rename(&from.path, &to.path, !noreplace)))
}

/// Права файлов не хранятся: вызов успешен, если файл есть.
pub fn chmod(p: &Place) -> i64 {
    stat(p).err().unwrap_or(0)
}

/// `truncate` по имени: закрытый файл `/files` не меняется.
pub async fn truncate_path(t: &Thread, p: &Place, len: u64) -> i64 {
    if p.db {
        changes::note(t);
        return dbfile::truncate_path(&p.path, len).await;
    }
    stat(p).err().unwrap_or(-EPERM)
}

/// Метки по имени: у закрытого файла `/files` не меняются.
pub fn set_times_path(p: &Place, mtime: impl FnOnce(fs::Times) -> i64) -> i64 {
    match stat(p) {
        Ok((_, _, _, old)) if p.db => dbfile::set_times_path(&p.path, mtime(old)),
        Ok(_) => -EPERM,
        Err(e) => e,
    }
}

/// Метки — часть неизменяемого файла: ставятся, пока он пишется.
pub fn set_times(f: &OpenFile, mtime: i64) -> i64 {
    match &f.kind {
        FileKind::Draft(w) => code(w.set_mtime(mtime)),
        FileKind::Db(h) => {
            h.set_mtime(mtime);
            0
        }
        _ => -EPERM,
    }
}

/// Каталог хранилища для [`FileKind::StoreDir`] и номер его узла.
pub fn dir(p: &Place) -> Result<(Dir, u64), i64> {
    let (id, ino) = match p.db {
        true => match dbstore::lookup(&p.path)? {
            dbstore::Found::Dir(id) => (id, dbstore::dir_ino(id)),
            dbstore::Found::File(_) => return Err(-ENOTDIR),
        },
        false => match filestore::lookup(&p.path)? {
            Found::Dir(id) => (id, filestore::dir_ino(id)),
            Found::File(_) => return Err(-ENOTDIR),
        },
    };
    Ok((Dir::new(id, p.path.clone(), p.db), ino))
}

/// Блоков по 4 КиБ у области и свободных.
fn space(t: &Thread, db: bool) -> (u64, u64) {
    let policy = &t.proc.policy;
    if db {
        return dbstore::space(policy.db.as_deref().unwrap_or(""));
    }
    filestore::space(policy.files.as_deref().unwrap_or(""))
}

/// То же для пути.
pub fn space_at(t: &Thread, p: &Place) -> (u64, u64) {
    space(t, p.db)
}

/// То же для открытого файла; `None` — он не из хранилища.
pub fn space_of(t: &Thread, f: &OpenFile) -> Option<(u64, u64)> {
    open_stat(f)?;
    let db = match &f.kind {
        FileKind::Db(_) => true,
        FileKind::StoreDir(d) => d.db,
        _ => false,
    };
    Some(space(t, db))
}

/// Запись каталога для `getdents64`: (имя, каталог ли, номер). `dir` —
/// нынешнее место каталога `f`, `last` — имя, отданное перед ней.
pub fn next_entry(
    f: &OpenFile,
    dir: &Place,
    index: u64,
    last: Option<&str>,
) -> Option<(String, bool, u64)> {
    match index {
        0 => Some((String::from("."), true, f.ino)),
        1 => Some((String::from(".."), true, 0)),
        _ if dir.db => dbfile::child(&dir.path, last),
        _ => filestore::child(&dir.path, last),
    }
}

/// Имя каталога под номером `n`, с нуля.
pub fn nth(dir: &Place, n: u64) -> Option<String> {
    let n = usize::try_from(n).ok()?;
    match dir.db {
        true => dbfile::nth(&dir.path, n),
        false => filestore::nth(&dir.path, n),
    }
}

/// Вызов обращается к файлу по имени: ждёт, если этот файл программа уже
/// записала, а закрывает в другом потоке ([`filestore::settle`]).
pub async fn settle(t: &mut Thread, dirfd: u64, path: u64) {
    if t.proc.policy.files.is_none() {
        return;
    }
    let place = files::read_path(t, path)
        .and_then(|p| files::absolute(t, i64::from(dirfd as i32), &p))
        .and_then(|p| place(t, &p, false))
        .ok()
        .flatten();
    if let Some(p) = place.filter(|p| !p.db) {
        filestore::settle(&p.path, false).await;
    }
}

/// То же перед чтением каталога `fd`.
pub async fn settle_dir(t: &mut Thread, fd: u64) {
    if t.proc.policy.files.is_none() {
        return;
    }
    let Some(f) = files::get(t, fd) else {
        return;
    };
    if let FileKind::StoreDir(d) = &f.kind
        && !d.db
        && *f.pos.lock() == 0
        && let Some(p) = d.now()
    {
        filestore::settle(&p.path, true).await;
    }
}

/// Файл хранилища под `fd`, открытый на чтение.
fn reader(t: &Thread, fd: u64) -> Option<Arc<OpenFile>> {
    t.proc.policy.files.as_ref()?;
    files::get(t, fd).filter(|f| matches!(f.kind, FileKind::Stored(_)))
}

/// Файл хранилища под `fd`, который пишется.
pub fn draft(t: &Thread, fd: u64) -> Option<Arc<OpenFile>> {
    t.proc.policy.files.as_ref()?;
    files::get(t, fd).filter(|f| matches!(f.kind, FileKind::Draft(_)))
}

/// Читает с диска то, что понадобится вызову; `None` — файл не из хранилища.
/// Пока ответ жив, данные в памяти.
pub async fn hold(
    t: &mut Thread,
    fd: u64,
    at: Option<u64>,
    len: u64,
) -> Result<Option<Held>, i64> {
    let Some(f) = reader(t, fd) else {
        return Ok(None);
    };
    let FileKind::Stored(r) = &f.kind else {
        return Ok(None);
    };
    let at = at.unwrap_or_else(|| *f.pos.lock());
    let _wait = pressure::Wait::new(&t.proc.cpu.pressure.disk);
    // Ожидание диска сигнал не прерывает, как в Linux: JavaScriptCore шлёт
    // сигналы потокам при каждой сборке мусора. Дальше вызов может ждать
    // сокет — уже прерываемо.
    t.sig.shield(true);
    let held = r.hold(at, len.min(MAX_CALL), Some(&t.proc.cpu)).await;
    t.sig.shield(false);
    if let Ok(h) = &held {
        t.proc.io.fetched(h.fetched);
    }
    held.map(Some)
}

/// Читается ли `fd` из хранилища.
pub fn readable(t: &Thread, fd: u64) -> bool {
    reader(t, fd).is_some()
}

/// Сколько передавать за вызов из файла `fd`: из хранилища — порциями, чтобы
/// вызов не ждал диск ради того, что сокет не примет.
pub fn transfer_step(t: &Thread, fd: u64) -> u64 {
    if readable(t, fd) { COPY } else { u64::MAX }
}

/// Источник sendfile, splice и copy_file_range, прочитанный с диска.
pub struct Source {
    /// Место в файле и данные с него; `None` — источник не из хранилища.
    held: Result<Option<(u64, Held)>, i64>,
    /// Файл, чья общая позиция ведёт вызов.
    cursor: Option<Arc<OpenFile>>,
}

/// [`hold`] для источника sendfile, splice и copy_file_range: место — по
/// указателю `ptr` или позиция файла.
pub async fn hold_source(t: &mut Thread, fd: u64, ptr: u64, len: u64) -> Source {
    let Some(f) = reader(t, fd) else {
        return Source { held: Ok(None), cursor: None };
    };
    let held = async {
        let at = files::read_offset(t, ptr)?.unwrap_or_else(|| *f.pos.lock());
        Ok(hold(t, fd, Some(at), len).await?.map(|h| (at, h)))
    };
    let held = held.await;
    Source { held, cursor: (ptr == 0).then_some(f) }
}

impl Source {
    /// Ответ вызова `r`: ошибка диска важнее. `None` — пока источник читали
    /// или ждали выхода, общую позицию сдвинули: начать сначала с новой.
    pub fn checked(self, r: i64) -> Option<i64> {
        match (r, self.held) {
            (MOVING, _) => None,
            (NOT_HELD, Err(e)) => Some(e),
            (NOT_HELD, Ok(Some((at, _)))) if self.cursor.is_some_and(|f| *f.pos.lock() != at) => None,
            (NOT_HELD, _) => Some(-EIO),
            _ => Some(r),
        }
    }
}

/// Вызов, который читает файл хранилища: сначала данные с диска, затем сам
/// вызов. Другой поток сдвинул общую позицию — ещё раз.
pub async fn reading(
    t: &mut Thread,
    fd: u64,
    at: Option<u64>,
    len: u64,
    mut op: impl FnMut(&mut Thread) -> i64,
) -> i64 {
    loop {
        let held = match hold(t, fd, at, len).await {
            Ok(h) => h,
            Err(e) => return e,
        };
        let r = op(t);
        drop(held);
        if r != NOT_HELD {
            return r;
        }
    }
}

/// Сумма длин iovec (для чтения вперёд); ошибки найдёт сам вызов.
pub fn iov_total(t: &Thread, iov: u64, count: u64) -> u64 {
    let mut total = 0u64;
    for (_, len) in iovecs(t, iov, count).unwrap_or_default() {
        total = total.saturating_add(len);
    }
    total
}

pub fn iovecs(t: &Thread, iov: u64, count: u64) -> Result<Vec<(u64, u64)>, i64> {
    if count > 1024 {
        return Err(-EINVAL);
    }
    let mut raw = buffer(count as usize * 16).ok_or(-ENOMEM)?;
    let space = t.proc.space.lock().read(iov, &mut raw);
    space.map_err(|_| -EFAULT)?;
    let mut out = Vec::with_capacity(count as usize);
    let mut sum = 0i64;
    for c in raw.as_chunks::<16>().0 {
        let (base, len) = c.split_at(8);
        let word = |b: &[u8]| b.iter().rev().fold(0u64, |n, &x| n << 8 | u64::from(x));
        let (base, len) = (word(base), word(len));
        sum = i64::try_from(len)
            .ok()
            .and_then(|n| sum.checked_add(n))
            .ok_or(-EINVAL)?;
        out.push((base, len));
    }
    Ok(out)
}

/// Дописывает `data`; позиция дескриптора идёт за концом файла.
async fn append(f: &OpenFile, at: Option<u64>, data: &[u8]) -> Result<usize, i64> {
    let FileKind::Draft(w) = &f.kind else {
        return Err(-EBADF);
    };
    let place = match at {
        _ if f.flags.load(Ordering::Relaxed) & O_APPEND != 0 => None,
        Some(at) => Some(at),
        None => Some(*f.pos.lock()),
    };
    let n = w.write(place, data).await?;
    if at.is_none() {
        *f.pos.lock() = w.size();
    }
    Ok(n)
}

/// write и pwrite64 в файл, который пишется.
pub async fn write(
    t: &mut Thread,
    f: &Arc<OpenFile>,
    buf: u64,
    len: u64,
    at: Option<u64>,
) -> i64 {
    if let Err(e) = f.check_access(true, at.is_some()) {
        return e;
    }
    // Прерванная запись началась бы заново и легла бы в файл второй раз.
    t.sig.shield(true);
    let _whole = f.turn.lock().await;
    write_part(t, f, buf, len, at).await
}

/// Одна часть записи. Очередь `OpenFile::turn` держит вызывающий, от первой
/// порции до последней: закрытие в другом потоке ждёт весь вызов ([`finish`]),
/// а не встаёт между порциями.
async fn write_part(
    t: &mut Thread,
    f: &Arc<OpenFile>,
    buf: u64,
    len: u64,
    at: Option<u64>,
) -> i64 {
    // Сколько записали прежние части writev.
    let before = t.written;
    let len = len.min(MAX_WRITE);
    let proc = t.proc.clone();
    let _wait = pressure::Wait::new(&proc.cpu.pressure.disk);
    let mut done = 0;
    while done < len {
        let n = (len - done).min(COPY) as usize;
        let failed = |e: i64| if done == 0 { e } else { done as i64 };
        let Some((mut data, _heap)) = proc.heap.disk_buffer(n) else {
            return failed(-ENOMEM);
        };
        let n = data.len();
        let Some(from) = buf.checked_add(done) else {
            return failed(-EFAULT);
        };
        let copied = t.proc.space.lock().read(from, &mut data);
        if copied.is_err() {
            return failed(-EFAULT);
        }
        let place = at.map(|a| a.saturating_add(done));
        match append(f, place, &data).await {
            Ok(k) => {
                done += k as u64;
                t.written = before + done;
                if k < n {
                    break;
                }
            }
            Err(e) => return failed(e),
        }
    }
    done as i64
}

pub async fn writev(
    t: &mut Thread,
    f: &Arc<OpenFile>,
    iov: u64,
    count: u64,
    at: Option<u64>,
) -> i64 {
    let parts = match iovecs(t, iov, count) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if let Err(e) = f.check_access(true, at.is_some()) {
        return e;
    }
    t.sig.shield(true);
    let _whole = f.turn.lock().await;
    let mut total = 0u64;
    for (base, len) in parts {
        let len = len.min(MAX_WRITE - total);
        if len == 0 {
            continue;
        }
        let place = at.map(|a| a.saturating_add(total));
        let r = write_part(t, f, base, len, place).await;
        if r < 0 {
            return if total == 0 { r } else { total as i64 };
        }
        total += r as u64;
        if (r as u64) < len {
            break;
        }
    }
    total as i64
}

/// sendfile и copy_file_range в файл, который пишется.
pub async fn copy(
    t: &mut Thread,
    input: u64,
    in_ptr: u64,
    out: &Arc<OpenFile>,
    out_ptr: u64,
    len: u64,
) -> i64 {
    let r = async {
        out.check_access(true, false)?;
        let source = files::get(t, input).ok_or(-EBADF)?;
        files::transfer_source(&source)?;
        let in_off = files::read_offset(t, in_ptr)?;
        let out_off = files::read_offset(t, out_ptr)?;
        // Общая позиция источника — за вызовом от чтения до сдвига. Файл,
        // который пишется, источником не бывает: взаимного ожидания нет.
        let _cursor = match in_off {
            None => Some(source.turn.lock().await),
            Some(_) => None,
        };
        let from = in_off.unwrap_or_else(|| *source.pos.lock());
        let len = len.min(COPY);
        let _held = hold(t, input, Some(from), len).await?;
        t.sig.shield(true);
        let _whole = out.turn.lock().await;
        let (data, _heap) = t.proc.heap.disk_buffer(len as usize).ok_or(-ENOMEM)?;
        let mut data = files::copied(&source, data);
        let n = files::read_into(&source, &mut data, Some(from))?;
        if n == 0 {
            return Ok(0);
        }
        let n = append(out, out_off, &data[..n]).await? as u64;
        source.audit_secret_read(&t.proc, n as usize);
        files::advance(t, &source, in_ptr, in_off, n)?;
        if let Some(o) = out_off {
            files::advance(t, out, out_ptr, Some(o), n)?;
        }
        Ok(n as i64)
    }
    .await;
    match r {
        Ok(n) => n,
        Err(NOT_HELD) => -EIO,
        Err(e) => e,
    }
}

pub async fn truncate(t: &Thread, f: &OpenFile, len: u64) -> i64 {
    changes::wrote(t, f);
    match &f.kind {
        FileKind::Draft(w) => match w.truncate(len) {
            Ok(()) => 0,
            Err(e) => e,
        },
        FileKind::Db(h) => match f.check_access(true, false) {
            Ok(()) => dbfile::truncate(h, len).await,
            Err(_) => -EINVAL,
        },
        _ => -EINVAL,
    }
}

/// Дописывает файл отдельной задачей: конец программы её не оборвёт. Сначала
/// — записи, которые уже начаты в других потоках.
async fn finish(t: &Thread, f: Arc<OpenFile>) -> i64 {
    // Закрытый дескриптор второй раз не закрыть, поэтому сигнал подождёт.
    t.sig.shield(true);
    crate::executor::detached(async move {
        let FileKind::Draft(w) = &f.kind else {
            return 0;
        };
        let _whole = f.turn.lock().await;
        if w.untouched() {
            return 0;
        }
        w.finish().await.err().unwrap_or(0)
    })
    .await
}

/// close: у файла, который пишется, — с ожиданием фиксации. Ожидание диска
/// в счёт давления входит: его видит программа.
pub async fn close(t: &mut Thread, fd: u64) -> i64 {
    let open = if t.pinned.is_empty() {
        draft(t, fd)
    } else {
        None
    };
    let r = files::close(t, fd);
    let Some(f) = open.filter(|_| r == 0) else {
        return r;
    };
    match last(&f) {
        true => end(t, alloc::vec![f]).await,
        false => 0,
    }
}

/// Дескриптор файла `f` закрыт; последний ли он и дописывать ли файл нам.
/// Считаются дескрипторы, а не ссылки: ссылку держит и начатая запись.
fn last(f: &OpenFile) -> bool {
    let FileKind::Draft(w) = &f.kind else {
        return false;
    };
    w.mark_closed();
    f.unreferenced() && w.begin_end()
}

/// Дописывает файлы без дескрипторов; ответ — первая ошибка. Всё — одной
/// отдельной задачей: конец программы не бросит ни один из них.
async fn end(t: &Thread, files: Vec<Arc<OpenFile>>) -> i64 {
    // Закрытый дескриптор второй раз не закрыть, поэтому сигнал подождёт.
    t.sig.shield(true);
    let _wait = pressure::Wait::new(&t.proc.cpu.pressure.disk);
    crate::executor::detached(async move {
        let mut first = 0;
        for f in files {
            if let FileKind::Draft(w) = &f.kind {
                let _whole = f.turn.lock().await;
                if let Err(e) = w.close().await
                    && first == 0
                {
                    first = e;
                }
            }
        }
        first
    })
    .await
}

/// Файлы, которые закрыли `close_range`, `dup2` и `dup3`: недописанные —
/// дописать. Ошибку эти вызовы не возвращают, как в Linux; она в логе.
pub async fn closed(t: &Thread, mut files: Vec<Arc<OpenFile>>) {
    // Остальное (сокеты) закрывается сразу, не дожидаясь диска.
    files.retain(|f| last(f));
    if !files.is_empty() {
        end(t, files).await;
    }
}

/// Последний дескриптор ушёл не через вызов программы (её конец, запуск
/// другой): если файл уже закрывали под другим номером, он дописан.
pub fn released(w: &Arc<Writer>) {
    if w.was_closed() && !w.ended() && !w.untouched() && w.begin_end() {
        let w = w.clone();
        crate::executor::spawn(async move {
            if let Err(e) = w.finish().await {
                log!("files", "cannot finish a file: error {e}");
            }
        });
    }
}

/// fsync: файл, который пишется, — дописан; у остального в `/files` —
/// фиксация каталога. `None` — дескриптор не из хранилища.
pub async fn sync(t: &mut Thread, fd: u64) -> Option<i64> {
    t.proc.policy.files.as_ref()?;
    let f = files::get(t, fd)?;
    let _wait = pressure::Wait::new(&t.proc.cpu.pressure.disk);
    match &f.kind {
        FileKind::Draft(_) => Some(finish(t, f.clone()).await),
        FileKind::StoreDir(d) if d.db => None,
        FileKind::Stored(r) => Some(code(filestore::sync(&r.file).await)),
        FileKind::StoreDir(_) => Some(code(filestore::commit().await)),
        _ => None,
    }
}
