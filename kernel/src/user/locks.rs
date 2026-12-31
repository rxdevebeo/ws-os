//! Рекомендательные блокировки файлов: `fcntl` (F_GETLK, F_SETLK, F_SETLKW,
//! их OFD-варианты) и `flock`. Нужны SQLite (WAL: байтовые диапазоны в
//! файле базы и `-shm`). В профиле — только с `file_locks = true`.
//!
//! Семантика Linux:
//! - POSIX-блокировки (`F_SETLK`) принадлежат процессу: снимаются при
//!   закрытии процессом любого дескриптора файла и при выходе процесса;
//! - OFD (`F_OFD_SETLK`) и `flock` принадлежат открытому файлу
//!   (описанию): снимаются, когда закрыт последний его дескриптор;
//! - `flock` и `fcntl` друг с другом не конфликтуют (разные пространства).
//!
//! `F_SETLKW` и `flock` без `LOCK_NB` ждут в очереди таблицы
//! (`locktable.rs`): их будит снятие мешающей блокировки, прерывают сигнал и
//! выход процесса. Процессы, ждущие друг друга в `F_SETLKW`, — `EDEADLK`.

use super::{Process, Thread};
use super::files::{EACCES, EAGAIN, EBADF, EFAULT, EINVAL, FileKind, OpenFile};
use super::locktable::{Lock, Owner, Span, Table};
use crate::sync::IrqMutex;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::Poll;

const F_GETLK: u64 = 5;
const F_SETLK: u64 = 6;
const F_SETLKW: u64 = 7;
const F_OFD_GETLK: u64 = 36;
const F_OFD_SETLK: u64 = 37;
const F_OFD_SETLKW: u64 = 38;

const F_RDLCK: i16 = 0;
const F_WRLCK: i16 = 1;
const F_UNLCK: i16 = 2;

const LOCK_SH: u64 = 1;
const LOCK_EX: u64 = 2;
const LOCK_NB: u64 = 4;
const LOCK_UN: u64 = 8;

/// Программа потока для счёта доли: экземпляры — отдельные процессы с одним
/// именем. Без манифеста имени нет — доля у каждого процесса своя.
fn program(proc: &Process) -> u64 {
    match proc.policy.name.as_bytes() {
        [] => u64::from(proc.pid),
        name => wsos_store::hash(1, name),
    }
}

static TABLE: IrqMutex<Table> = IrqMutex::new("file locks", Table::new());

/// Меняет таблицу и будит тех, кто этого ждал.
fn with<R>(f: impl FnOnce(&mut Table) -> R) -> R {
    let (r, wakers) = {
        let mut table = TABLE.lock();
        (f(&mut table), table.ready())
    };
    for w in wakers {
        w.wake();
    }
    r
}

/// Снимает блокировки, которые выберет `gone`. Очередь пересматривается, только
/// если что-то снято: `close_range` зовёт это на каждый дескриптор.
fn release(gone: impl Fn(&Span) -> bool) {
    let wakers = {
        let mut table = TABLE.lock();
        if !table.release(gone) {
            return;
        }
        table.ready()
    };
    for w in wakers {
        w.wake();
    }
}

/// Ключ файла для блокировок; `None` — файл, который не блокируется
/// (сокет, канал событий...): Linux принимает, здесь `EBADF` не нужен —
/// вызов просто успешен.
///
/// Не адрес данных: у пустого среза или `Vec` он висячий (`0x1`), и все
/// пустые файлы делили бы одну блокировку (аудит 2026-12-17, проход 3, L3).
/// Файл образа — по номеру узла: он уникален в дереве, а указатели ядра
/// лежат в верхней половине и с ним не совпадут.
///
/// Файлы образа и ядра программы не меняют, а видят их многие: блокировка на
/// них — только между процессами одной программы. Иначе сосед, взяв `flock`
/// на чужой код или библиотеку, остановил бы тех, кто так ждёт очереди.
fn key(proc: &Process, f: &OpenFile) -> Option<(usize, u64)> {
    use super::files::Data;
    let shared = matches!(f.kind, FileKind::Mem(_) | FileKind::Db(_));
    let file = match &f.kind {
        FileKind::Mem(m) => Some(Arc::as_ptr(m) as usize),
        FileKind::Data(Data::Static(_)) if f.ino != 0 => Some(f.ino as usize),
        FileKind::Data(Data::Static(s)) => Some(s.as_ptr() as usize),
        FileKind::Data(Data::Owned(v)) => Some(Arc::as_ptr(v) as usize),
        FileKind::Data(Data::Secret(v)) => Some(Arc::as_ptr(v) as usize),
        FileKind::Data(Data::Keys(v)) => Some(Arc::as_ptr(v) as usize),
        // Номера файлов `/db` с номерами узлов не пересекаются (`dbfile.rs`).
        FileKind::Db(_) => Some(f.ino as usize),
        _ => None,
    };
    Some((file?, if shared { 0 } else { program(proc) }))
}

/// Снимает все POSIX-блокировки процесса на файле (закрытие дескриптора).
pub fn closed(proc: &Process, f: &OpenFile) {
    let pid = proc.pid;
    if let Some(file) = key(proc, f) {
        release(|s| s.file == file && s.owner == Owner::Process(pid));
    }
}

/// Последний дескриптор открытого файла закрыт: его OFD- и `flock`-блокировки.
pub fn released(d: u64) {
    release(|s| s.owner == Owner::Desc(d) || s.owner == Owner::Flock(d));
}

/// Процесс завершился: его POSIX-блокировки.
pub fn exited(pid: u32) {
    release(|s| s.owner == Owner::Process(pid));
}

/// struct flock (x86-64): l_type i16, l_whence i16, l_start i64, l_len i64, l_pid i32.
struct Flock {
    kind: i16,
    whence: i16,
    start: i64,
    len: i64,
}

/// Размер struct flock.
const FLOCK: usize = 32;

fn parse_flock(b: &[u8; FLOCK]) -> Flock {
    Flock {
        kind: i16::from_le_bytes([b[0], b[1]]),
        whence: i16::from_le_bytes([b[2], b[3]]),
        start: i64::from_le_bytes(b[8..16].try_into().unwrap()),
        len: i64::from_le_bytes(b[16..24].try_into().unwrap()),
    }
}

fn encode_flock(kind: i16, start: u64, end: u64, pid: i32) -> [u8; FLOCK] {
    let mut b = [0u8; FLOCK];
    b[0..2].copy_from_slice(&kind.to_le_bytes());
    b[8..16].copy_from_slice(&(start as i64).to_le_bytes());
    let len = if end == u64::MAX {
        0
    } else {
        (end - start) as i64
    };
    b[16..24].copy_from_slice(&len.to_le_bytes());
    b[24..28].copy_from_slice(&pid.to_le_bytes());
    b
}

/// Файл чужих данных, открытых программе на чтение (`data_read_only`):
/// блокировок на нём не даётся. И общая, взятая навсегда, остановила бы
/// запись владельца.
fn foreign(proc: &Process, f: &OpenFile) -> bool {
    // Общая память базы (`-shm`) — обычный файл с путём в `/db`.
    let db = |path: &str| {
        let rest = path.strip_prefix(crate::dbstore::MOUNT);
        proc.policy.db.is_some() && rest.is_some_and(|r| r.starts_with('/'))
    };
    proc.policy.data_read_only && (db(&f.path) || super::files::in_data(&f.path))
}

/// Диапазон `[start, end)` из struct flock.
fn range(f: &OpenFile, fl: &Flock) -> Result<(u64, u64), i64> {
    let base: i64 = match fl.whence {
        0 => 0,
        1 => *f.pos.lock() as i64,
        2 => match &f.kind {
            FileKind::Mem(m) => m.len() as i64,
            FileKind::Data(d) => d.bytes().len() as i64,
            FileKind::Db(h) => h.stat()?.len as i64,
            _ => 0,
        },
        _ => return Err(-EINVAL),
    };
    let start = base.checked_add(fl.start).ok_or(-EINVAL)?;
    let (start, end) = match fl.len {
        0 => (start, i64::MAX),
        n if n > 0 => (start, start.checked_add(n).ok_or(-EINVAL)?),
        n => (start.checked_add(n).ok_or(-EINVAL)?, start),
    };
    if start < 0 {
        return Err(-EINVAL);
    }
    let end = if end == i64::MAX {
        u64::MAX
    } else {
        end as u64
    };
    Ok((start as u64, end))
}

/// Место в очереди ожидающих; уходит вместе с вызовом, в том числе прерванным.
struct Ticket(u64);

impl Drop for Ticket {
    fn drop(&mut self) {
        TABLE.lock().cancel(self.0);
    }
}

/// Берёт или снимает блокировку; `blocking` — дождавшись её.
async fn take(span: Span, write: Option<bool>, blocking: bool) -> i64 {
    let code = |r: Result<(), i64>| r.err().unwrap_or(0);
    let r = with(|t| t.take(span, write));
    let (Err(e), Some(kind), true) = (r, write, blocking) else {
        return code(r);
    };
    if e != -EAGAIN {
        return e;
    }
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let ticket = Ticket(NEXT.fetch_add(1, Ordering::Relaxed));
    let want = Lock { span, write: kind };
    core::future::poll_fn(|cx| {
        with(|t| match t.take(span, write) {
            Err(e) if e == -EAGAIN => match t.wait(ticket.0, want, cx.waker()) {
                Ok(()) => Poll::Pending,
                Err(e) => Poll::Ready(e),
            },
            r => Poll::Ready(code(r)),
        })
    })
    .await
}

/// Команда блокировки `fcntl`.
#[derive(Clone, Copy)]
struct Command {
    ofd: bool,
    get: bool,
    blocking: bool,
}

impl Command {
    fn parse(cmd: u64) -> Option<Self> {
        let (ofd, get, blocking) = match cmd {
            F_GETLK => (false, true, false),
            F_SETLK => (false, false, false),
            F_SETLKW => (false, false, true),
            F_OFD_GETLK => (true, true, false),
            F_OFD_SETLK => (true, false, false),
            F_OFD_SETLKW => (true, false, true),
            _ => return None,
        };
        Some(Self { ofd, get, blocking })
    }
}

/// Что осталось сделать после разбора вызова.
enum Step {
    /// Ответ — ноль.
    Done,
    /// `F_GETLK`: начало struct flock, которое надо записать программе.
    Reply([u8; FLOCK], usize),
    /// Взять блокировку (`None` — снять).
    Take(Span, Option<bool>),
}

/// Разбирает вызов и отвечает на `F_GETLK`; таблицу не меняет.
fn plan(proc: &Process, f: &OpenFile, c: Command, fl: &Flock) -> Result<Step, i64> {
    let (start, end) = range(f, fl)?;
    let owner = if c.ofd {
        Owner::Desc(f.id)
    } else {
        Owner::Process(proc.pid)
    };
    let write = match fl.kind {
        F_RDLCK => Some(false),
        F_WRLCK => Some(true),
        F_UNLCK => None,
        _ => return Err(-EINVAL),
    };
    // Права: на чтение — открыт на чтение, на запись — на запись (EBADF).
    let acc = f.flags.load(Ordering::Relaxed) & 3;
    if write == Some(true) && acc == 0 || write == Some(false) && acc == 1 {
        return Err(-EBADF);
    }
    let Some(file) = key(proc, f) else {
        return Ok(if c.get {
            Step::Reply(encode_flock(F_UNLCK, start, end, 0), FLOCK)
        } else {
            Step::Done
        });
    };
    if write.is_some() && !c.get && foreign(proc, f) {
        return Err(-EACCES);
    }
    let span = Span {
        file,
        owner,
        start,
        end,
        by: program(proc),
    };
    if !c.get {
        return Ok(Step::Take(span, write));
    }
    let want = Lock {
        span,
        write: write.ok_or(-EINVAL)?,
    };
    let found = TABLE.lock().conflict(want);
    Ok(match found {
        // Как в Linux: меняется только l_type.
        None => Step::Reply(encode_flock(F_UNLCK, 0, 0, 0), size_of::<i16>()),
        Some(l) => {
            let pid = match l.span.owner {
                Owner::Process(p) => p as i32,
                _ => -1,
            };
            let kind = if l.write { F_WRLCK } else { F_RDLCK };
            Step::Reply(encode_flock(kind, l.span.start, l.span.end, pid), FLOCK)
        }
    })
}

/// Блокировка взята. Дескриптор тем временем мог закрыть другой поток (на
/// своём ядре — в любой миг): снять её было уже некому.
fn taken(proc: &Process, fd: u64, f: &Arc<OpenFile>, c: Command, write: Option<bool>) -> i64 {
    if !c.ofd && write.is_some() {
        let now = proc.files.lock().get(fd);
        if !now.is_some_and(|now| Arc::ptr_eq(&now, f)) {
            closed(proc, f);
            return -EBADF;
        }
    }
    0
}

/// `fcntl` с командой блокировки; `None` — команда не о блокировках.
pub async fn fcntl(t: &mut Thread, fd: u64, cmd: u64, arg: u64) -> Option<i64> {
    let c = Command::parse(cmd)?;
    let Some(f) = t.proc.files.lock().get(fd) else {
        return Some(-EBADF);
    };
    let mut b = [0u8; FLOCK];
    if t.proc.space.lock().read(arg, &mut b).is_err() {
        return Some(-EFAULT);
    }
    Some(match plan(&t.proc, &f, c, &parse_flock(&b)) {
        Err(e) => e,
        Ok(Step::Done) => 0,
        Ok(Step::Reply(b, n)) => match t.proc.space.lock().write(arg, &b[..n]) {
            Ok(_) => 0,
            Err(_) => -EFAULT,
        },
        Ok(Step::Take(span, write)) => match take(span, write, c.blocking).await {
            0 => taken(&t.proc, fd, &f, c, write),
            e => e,
        },
    })
}

/// [`fcntl`] на ядре потока ([`super::fast`]): обычный файл в памяти, смещение от
/// начала, ждать не нужно. SQLite блокирует файл базы по десятку раз на запрос,
/// и каждый такой вызов ходил бы на CPU 0. `read` и `write` — память программы
/// по адресу аргумента. `None` — вызов выполнит CPU 0, здесь следов нет.
pub fn fcntl_here(
    proc: &Process,
    fd: u64,
    f: &Arc<OpenFile>,
    cmd: u64,
    read: impl FnOnce(&mut [u8]) -> bool,
    write: impl FnOnce(&[u8]) -> bool,
) -> Option<i64> {
    let c = Command::parse(cmd)?;
    let mut b = [0u8; FLOCK];
    if !matches!(f.kind, FileKind::Mem(_)) || !read(&mut b) {
        return None;
    }
    let fl = parse_flock(&b);
    if fl.whence != 0 {
        return None;
    }
    match plan(proc, f, c, &fl) {
        Err(e) => Some(e),
        Ok(Step::Done) => Some(0),
        Ok(Step::Reply(b, n)) => write(&b[..n]).then_some(0),
        Ok(Step::Take(span, kind)) => match with(|t| t.take(span, kind)) {
            Ok(()) => Some(taken(proc, fd, f, c, kind)),
            Err(e) if e == -EAGAIN && c.blocking => None,
            Err(e) => Some(e),
        },
    }
}

/// `flock(fd, op)`.
pub async fn flock(t: &mut Thread, fd: u64, op: u64) -> i64 {
    let Some(f) = t.proc.files.lock().get(fd) else {
        return -EBADF;
    };
    let Some(file) = key(&t.proc, &f) else { return 0 };
    let write = match op & !LOCK_NB {
        LOCK_SH => Some(false),
        LOCK_EX => Some(true),
        LOCK_UN => None,
        _ => return -EINVAL,
    };
    if write.is_some() && foreign(&t.proc, &f) {
        return -EACCES;
    }
    let span = Span {
        file,
        owner: Owner::Flock(f.id),
        start: 0,
        end: u64::MAX,
        by: program(&t.proc),
    };
    take(span, write, op & LOCK_NB == 0).await
}
