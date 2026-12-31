//! Вызовы к файлам на ядре программы: `stat`, `access`, `readlink`,
//! `getdents`, `open` на чтение, чтение и закрытие обычного файла.
//!
//! Дерево файлов — общее; здесь его только читают ([`fs::peek`]), несколько
//! ядер сразу: код CPU 0 между двумя своими захватами дерева считает его
//! прежним. CPU 0 меняет его дольше нескольких мкс — вызов уходит туда.
//!
//! На CPU 0 (`None`) остаются синтетические файлы, `/files` и `/db`, запись,
//! создание и всё, чего не решить без следов: кривой путь, чужой дескриптор,
//! страницы программы, которых ещё нет. Ответы — те же, что у
//! `user::files`: их сверяет `tools/test-file-calls.sh`.

use super::{EINVAL, Mem, file, release};
use crate::fs::{self, ENOTDIR, Kind, Node, S_IFDIR, S_IFMT, Times};
use crate::sync::IrqGuard;
use crate::user::files::{self, Data, FileKind, OpenFile};
use crate::user::{Process, stored};
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;

const EACCES: i64 = 13;
const EIO: i64 = 5;
const ENOTTY: i64 = 25;
const ERANGE: i64 = 34;

pub(super) const CWD: i64 = -100;
const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
const AT_EMPTY_PATH: u64 = 0x1000;
const O_ACCMODE: u64 = 3;
const O_CREAT: u64 = 0o100;
const O_TRUNC: u64 = 0o1000;
const O_DIRECTORY: u64 = 0o200000;
const O_NOFOLLOW: u64 = 0o400000;
/// Бит `O_TMPFILE` сверх `O_DIRECTORY`.
const O_TMPFILE: u64 = 0o20000000;

/// Пути длиннее — на CPU 0.
const MAX_PATH: usize = 1024;
/// Больше за вызов отсюда не читается: копия идёт с запрещёнными прерываниями.
const MAX_READ: usize = 64 * 1024;
/// Ответ `getdents64` за вызов.
const MAX_DENTS: u64 = 32 * 1024;

/// Ссылка на открытый файл на время вызова.
struct Open(Option<Arc<OpenFile>>);

impl Open {
    fn get(proc: &Process, fd: u64) -> Option<Self> {
        file(proc, fd).map(|f| Self(Some(f)))
    }
}

impl core::ops::Deref for Open {
    type Target = OpenFile;

    fn deref(&self) -> &OpenFile {
        self.0.as_ref().expect("held until drop")
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        if let Some(f) = self.0.take() {
            release(f);
        }
    }
}

/// То, что `stat` сообщает об узле.
struct Meta {
    mode: u32,
    ino: u64,
    size: u64,
    times: Times,
    links: u32,
}

impl Meta {
    fn of(n: &Node) -> Self {
        Self {
            mode: n.mode(),
            ino: n.ino,
            size: n.size(),
            times: files::node_times(n),
            links: n.links(),
        }
    }

    fn stat(&self) -> [u8; 144] {
        files::stat_bytes(self.mode, self.ino, self.size, self.times, self.links)
    }
}

/// Путь программы: по странице за раз, до нуля.
fn read_path<'b>(mem: &Mem, addr: u64, buf: &'b mut [u8; MAX_PATH]) -> Option<&'b str> {
    let mut len = 0;
    let end = loop {
        let at = addr.checked_add(len as u64)?;
        // Следующей страницы может и не быть.
        let n = (4096 - (at % 4096) as usize).min(64).min(MAX_PATH - len);
        if n == 0 || !mem.read(at, &mut buf[len..len + n]) {
            return None;
        }
        if let Some(z) = buf[len..len + n].iter().position(|&b| b == 0) {
            break len + z;
        }
        len += n;
    };
    let path = &buf[..end];
    if path.split(|&b| b == b'/').any(|name| name.len() > 255) {
        return None;
    }
    core::str::from_utf8(path).ok()
}

/// Узел по пути глазами программы: `f(канонический путь, узел)` или ошибка
/// поиска. `None` — решит CPU 0.
fn find<R>(
    proc: &Process,
    dirfd: i64,
    path: &str,
    follow: bool,
    f: impl FnOnce(String, &Node, u64) -> R,
) -> Option<Result<R, i64>> {
    if path.is_empty() {
        return None;
    }
    let mut from = None;
    let full = if path.starts_with('/') {
        fs::join("/", path)
    } else {
        let dir = match dirfd {
            CWD => Open(Some(proc.files.lock().cwd.clone())),
            _ => Open::get(proc, dirfd as u64)?,
        };
        if !matches!(dir.kind, FileKind::Dir(_)) {
            return None;
        }
        fs::join(&from.insert(dir).path, path)
    };
    // Шаг назад от имени бывает и из хранилища, и от файлов ядра.
    if fs::has_up(&full) || files::may_be_synthetic(&full) {
        return None;
    }
    let policy = &proc.policy;
    fs::peek(policy.generation, policy.binds.as_ref(), |tree| {
        // Каталог дескриптора переименовали или удалили.
        if from.as_ref().is_some_and(|dir| !files::dir_stands(tree, dir)) {
            return None;
        }
        if stored::leads(policy, tree, &full, follow) {
            return None;
        }
        let found = tree.find_in(full, fs::wants_dir(path), follow);
        Some(found.map(|(canon, n, dir)| f(canon, n, dir)))
    })?
}

/// Раскрывать ли ссылку в последнем компоненте.
fn follows(flags: u64, path: &str) -> bool {
    flags & AT_SYMLINK_NOFOLLOW == 0 || fs::wants_dir(path)
}

/// `struct stat` по пути или (`AT_EMPTY_PATH`) по дескриптору.
fn stat_of(
    proc: &Process,
    mem: &Mem,
    dirfd: i64,
    path: u64,
    flags: u64,
) -> Option<Result<[u8; 144], i64>> {
    let mut buf = [0; MAX_PATH];
    let path = read_path(mem, path, &mut buf)?;
    if path.is_empty() && flags & AT_EMPTY_PATH != 0 {
        return open_stat(proc, dirfd as u64).map(Ok);
    }
    let found = find(proc, dirfd, path, follows(flags, path), |_, n, _| Meta::of(n))?;
    Some(found.map(|m| m.stat()))
}

/// stat, lstat, newfstatat.
pub(super) fn stat(
    proc: &Process,
    mem: &Mem,
    dirfd: i64,
    path: u64,
    out: u64,
    flags: u64,
) -> Option<i64> {
    match stat_of(proc, mem, dirfd, path, flags)? {
        Ok(st) => mem.write(out, &st).then_some(0),
        Err(e) => Some(e),
    }
}

pub(super) fn statx(
    proc: &Process,
    mem: &Mem,
    dirfd: i64,
    path: u64,
    flags: u64,
    mask: u64,
    out: u64,
) -> Option<i64> {
    /// `AT_NO_AUTOMOUNT`; прочие флаги и неверная маска — на CPU 0.
    const IGNORED: u64 = 0x800;
    let known = AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH | IGNORED;
    if flags & 0xffff_ffff & !known != 0 || mask & 0x8000_0000 != 0 {
        return None;
    }
    match stat_of(proc, mem, dirfd, path, flags)? {
        Ok(st) => mem.write(out, &files::statx_bytes(&st)).then_some(0),
        Err(e) => Some(e),
    }
}

pub(super) fn fstat(proc: &Process, mem: &Mem, fd: u64, out: u64) -> Option<i64> {
    let st = open_stat(proc, fd)?;
    mem.write(out, &st).then_some(0)
}

/// `files::file_stat` обычного файла.
fn open_stat(proc: &Process, fd: u64) -> Option<[u8; 144]> {
    let f = Open::get(proc, fd)?;
    let policy = &proc.policy;
    // Права и метки могли смениться после открытия.
    let now = || {
        fs::peek(policy.generation, policy.binds.as_ref(), |tree| {
            let now = files::node_now(tree, &f).map(|n| n.1);
            match &f.kind {
                FileKind::Dir(seen) => Some(seen.meta(now)),
                _ => now.map(|n| (n.mode(), files::node_times(n))),
            }
        })
    };
    let (size, times, mode) = match &f.kind {
        // Общие у всех имён, и без имени — тоже его.
        FileKind::Mem(m) => (m.len(), m.times(), m.names.mode()),
        FileKind::Dir(_) | FileKind::Data(Data::Static(_)) => {
            let now = now()?;
            let size = match &f.kind {
                FileKind::Data(d) => d.bytes().len() as u64,
                _ => 4096,
            };
            (size, now.map(|n| n.1).unwrap_or_default(), now.map(|n| n.0))
        }
        _ => return None,
    };
    Some(files::stat_bytes(mode.unwrap_or(f.mode()), f.ino, size, times, f.links()))
}

/// access, faccessat.
pub(super) fn access(
    proc: &Process,
    mem: &Mem,
    dirfd: i64,
    path: u64,
    mode: u64,
) -> Option<i64> {
    let mut buf = [0; MAX_PATH];
    let path = read_path(mem, path, &mut buf)?;
    let found = find(proc, dirfd, path, true, |canon, n, _| {
        let runs = n.mode() & 0o111 != 0 || n.mode() & S_IFMT == S_IFDIR;
        if mode & 1 != 0 && !runs || mode & 2 != 0 && files::read_only(proc, &canon) {
            -EACCES
        } else {
            0
        }
    })?;
    Some(found.unwrap_or_else(|e| e))
}

pub(super) fn readlink(
    proc: &Process,
    mem: &Mem,
    dirfd: i64,
    path: u64,
    out: u64,
    size: u64,
) -> Option<i64> {
    if size as i32 <= 0 {
        return None;
    }
    let mut buf = [0; MAX_PATH];
    let path = read_path(mem, path, &mut buf)?;
    let target = find(proc, dirfd, path, false, |_, n, _| match &n.kind {
        Kind::Symlink(to) => Ok(to.to_string()),
        _ => Err(-EINVAL),
    })?;
    match target.and_then(|t| t) {
        Ok(to) => {
            let n = to.len().min(size as usize);
            mem.write(out, &to.as_bytes()[..n]).then_some(n as i64)
        }
        Err(e) => Some(e),
    }
}

/// open и openat, которые ничего не меняют.
pub(super) fn open(proc: &Process, mem: &Mem, dirfd: i64, path: u64, flags: u64) -> Option<i64> {
    if flags & (O_ACCMODE | O_CREAT | O_TRUNC | O_TMPFILE) != 0 {
        return None;
    }
    let mut buf = [0; MAX_PATH];
    let path = read_path(mem, path, &mut buf)?;
    let follow = flags & O_NOFOLLOW == 0 || fs::wants_dir(path);
    let found = find(proc, dirfd, path, follow, |canon, n, dir| {
        let kind = match &n.kind {
            Kind::Dir => FileKind::Dir(files::Seen::found(n)),
            _ if flags & O_DIRECTORY != 0 => return Err(-ENOTDIR),
            Kind::Symlink(_) => return Err(-fs::ELOOP),
            Kind::File(data) => FileKind::Data(Data::Static(data)),
            Kind::Mem(m) if m.damaged() => return Err(-EIO),
            Kind::Mem(m) => FileKind::Mem(m.clone()),
        };
        Ok((kind, canon, (n.mode(), n.ino, dir)))
    })?;
    Some(match found.and_then(|r| r) {
        Ok((kind, canon, node)) => files::install_file(proc, kind, canon, node, flags),
        Err(e) => e,
    })
}

pub(super) fn close(proc: &Process, fd: u64) -> Option<i64> {
    let (f, epolls) = files::close_plain(proc, fd)?;
    for f in epolls {
        release(f);
    }
    release(f);
    Some(0)
}

/// Общая позиция файла. `None` — её между своими порциями держит вызов на
/// CPU 0 (`OpenFile::turn`): в его очередь встают там. Очередь проверяется под
/// замком позиции: занявший её после проверки прочтёт уже новую позицию.
fn position(f: &OpenFile) -> Option<IrqGuard<'_, u64>> {
    let pos = f.pos.lock();
    (!f.turn.busy()).then_some(pos)
}

pub(super) fn seek(proc: &Process, fd: u64, off: u64, whence: u64) -> Option<i64> {
    let f = Open::get(proc, fd)?;
    if !f.is_plain() {
        return None;
    }
    let mut pos = position(&f)?;
    Some(files::seek_in(&f, &mut pos, off as i64, whence))
}

/// Обычный файл на `isatty` отвечает `ENOTTY`: так его проверяют PHP, Python
/// и stdio после каждого открытия.
pub(super) fn ioctl(proc: &Process, fd: u64, cmd: u64) -> Option<i64> {
    const TCGETS: u64 = 0x5401;
    const TIOCGWINSZ: u64 = 0x5413;
    let f = Open::get(proc, fd)?;
    (f.is_plain() && matches!(cmd, TCGETS | TIOCGWINSZ)).then_some(-ENOTTY)
}

/// Чтение обычного файла: с позиции `at` или с текущей.
pub(super) fn read(mem: &Mem, f: &OpenFile, buf: u64, len: u64, at: Option<u64>) -> Option<i64> {
    f.check_access(false, at.is_some()).ok()?;
    let size = match &f.kind {
        FileKind::Mem(m) => m.len(),
        FileKind::Data(Data::Static(d)) => d.len() as u64,
        _ => return None,
    };
    // Чтению с заданной позиции очередь не нужна.
    let mut pos = match at {
        Some(_) => None,
        None => Some(position(f)?),
    };
    let from = at.or(pos.as_deref().copied())?;
    if from > i64::MAX as u64 {
        return None;
    }
    let n = size.saturating_sub(from).min(len);
    let n = usize::try_from(n).ok().filter(|&n| n <= MAX_READ)?;
    // Буфер проверяется и у пустого чтения; дальше отказа уже нет.
    if len != 0 && !mem.writable(buf, n.max(1)) {
        return None;
    }
    let put = |part: &[u8], at: usize| mem.write(buf + at as u64, part);
    let n = match &f.kind {
        FileKind::Mem(m) => m.read_with(from, n, put)?,
        FileKind::Data(Data::Static(d)) if n != 0 => {
            let from = from as usize;
            mem.write(buf, &d[from..from + n]).then_some(n)?
        }
        _ => 0,
    };
    if let Some(pos) = &mut pos {
        **pos += n as u64;
    }
    Some(n as i64)
}

pub(super) fn pread(
    proc: &Process,
    mem: &Mem,
    fd: u64,
    buf: u64,
    len: u64,
    at: u64,
) -> Option<i64> {
    let f = Open::get(proc, fd)?;
    read(mem, &f, buf, len, Some(at))
}

pub(super) fn getdents(proc: &Process, mem: &Mem, fd: u64, buf: u64, size: u64) -> Option<i64> {
    let f = Open::get(proc, fd)?;
    // Корень — там же: в нём и `/files`, и `/db`.
    let FileKind::Dir(seen) = &f.kind else {
        return None;
    };
    let room = size.min(MAX_DENTS);
    if !crate::memory::heap_allows(room) {
        return None;
    }
    let mut out = Vec::new();
    out.try_reserve_exact(room as usize).ok()?;
    let mut pos = position(&f)?;
    let policy = &proc.policy;
    let (next, last, more) = fs::peek(policy.generation, policy.binds.as_ref(), |tree| {
        files::list_dir(tree, &f, seen, *pos, room, &mut out)
    })??;
    // Не поместилось и одно имя.
    if out.is_empty() && more || !mem.write(buf, &out) {
        return None;
    }
    *pos = next;
    seen.set(next, last);
    Some(out.len() as i64)
}

pub(super) fn getcwd(proc: &Process, mem: &Mem, buf: u64, size: u64) -> Option<i64> {
    let dir = Open(Some(proc.files.lock().cwd.clone()));
    let policy = &proc.policy;
    // Каталог перенесли или удалили — путь найдёт CPU 0.
    let stands = fs::peek(policy.generation, policy.binds.as_ref(), |tree| files::dir_stands(tree, &dir))?;
    if !stands {
        return None;
    }
    let mut cwd = dir.path.clone().into_bytes();
    cwd.push(0);
    if cwd.len() as u64 > size {
        return Some(-ERANGE);
    }
    mem.write(buf, &cwd).then_some(cwd.len() as i64)
}
