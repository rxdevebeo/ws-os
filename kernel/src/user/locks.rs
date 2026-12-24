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

fn read_flock(t: &Thread, addr: u64) -> Result<Flock, i64> {
    let mut b = [0u8; 32];
    t.proc
        .space
        .lock()
        .read(addr, &mut b)
        .map_err(|_| -EFAULT)?;
    Ok(Flock {
        kind: i16::from_le_bytes([b[0], b[1]]),
        whence: i16::from_le_bytes([b[2], b[3]]),
        start: i64::from_le_bytes(b[8..16].try_into().unwrap()),
        len: i64::from_le_bytes(b[16..24].try_into().unwrap()),
    })
}

fn write_flock(t: &Thread, addr: u64, kind: i16, start: u64, end: u64, pid: i32) -> i64 {
    let mut b = [0u8; 32];
    b[0..2].copy_from_slice(&kind.to_le_bytes());
    b[8..16].copy_from_slice(&(start as i64).to_le_bytes());
    let len = if end == u64::MAX {
        0
    } else {
        (end - start) as i64
    };
    b[16..24].copy_from_slice(&len.to_le_bytes());
    b[24..28].copy_from_slice(&pid.to_le_bytes());
    if t.proc.space.lock().write(addr, &b).is_ok() {
        0
    } else {
        -EFAULT
    }
}

/// Файл чужих данных, открытых программе на чтение (`data_read_only`):
/// блокировок на нём не даётся. И общая, взятая навсегда, остановила бы
/// запись владельца.
fn foreign(t: &Thread, f: &OpenFile) -> bool {
    // Общая память базы (`-shm`) — обычный файл с путём в `/db`.
    let db = |path: &str| {
        let rest = path.strip_prefix(crate::dbstore::MOUNT);
        t.proc.policy.db.is_some() && rest.is_some_and(|r| r.starts_with('/'))
    };
    t.proc.policy.data_read_only && (db(&f.path) || super::files::in_data(&f.path))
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

/// `fcntl` с командой блокировки; `None` — команда не о блокировках.
pub async fn fcntl(t: &mut Thread, fd: u64, cmd: u64, arg: u64) -> Option<i64> {
    let (ofd, get, blocking) = match cmd {
        F_GETLK => (false, true, false),
        F_SETLK => (false, false, false),
        F_SETLKW => (false, false, true),
        F_OFD_GETLK => (true, true, false),
        F_OFD_SETLK => (true, false, false),
        F_OFD_SETLKW => (true, false, true),
        _ => return None,
    };
    let Some(f) = t.proc.files.lock().get(fd) else {
        return Some(-EBADF);
    };
    let fl = match read_flock(t, arg) {
        Ok(fl) => fl,
        Err(e) => return Some(e),
    };
    let (start, end) = match range(&f, &fl) {
        Ok(r) => r,
        Err(e) => return Some(e),
    };
    let owner = if ofd {
        Owner::Desc(f.id)
    } else {
        Owner::Process(t.proc.pid)
    };
    let write = match fl.kind {
        F_RDLCK => Some(false),
        F_WRLCK => Some(true),
        F_UNLCK => None,
        _ => return Some(-EINVAL),
    };
    // Права: на чтение — открыт на чтение, на запись — на запись (EBADF).
    let acc = f.flags.load(Ordering::Relaxed) & 3;
    if write == Some(true) && acc == 0 || write == Some(false) && acc == 1 {
        return Some(-EBADF);
    }
    let Some(file) = key(&t.proc, &f) else {
        return Some(if get {
            write_flock(t, arg, F_UNLCK, start, end, 0)
        } else {
            0
        });
    };
    if write.is_some() && !get && foreign(t, &f) {
        return Some(-EACCES);
    }
    let span = Span {
        file,
        owner,
        start,
        end,
        by: program(&t.proc),
    };
    if get {
        if write.is_none() {
            return Some(-EINVAL);
        }
        let want = Lock {
            span,
            write: write == Some(true),
        };
        let found = TABLE.lock().conflict(want);
        return Some(match found {
            // Как в Linux: меняется только l_type.
            None if t
                .proc
                .space
                .lock()
                .write(arg, &F_UNLCK.to_le_bytes())
                .is_err() =>
            {
                -EFAULT
            }
            None => 0,
            Some(l) => {
                let pid = match l.span.owner {
                    Owner::Process(p) => p as i32,
                    _ => -1,
                };
                write_flock(
                    t,
                    arg,
                    if l.write { F_WRLCK } else { F_RDLCK },
                    l.span.start,
                    l.span.end,
                    pid,
                )
            }
        });
    }
    let r = take(span, write, blocking).await;
    // Дескриптор тем временем закрыл другой поток (на своём ядре — в любой
    // миг): снять блокировку было уже некому.
    if !ofd && write.is_some() && r == 0 {
        let now = t.proc.files.lock().get(fd);
        if !now.is_some_and(|now| Arc::ptr_eq(&now, &f)) {
            closed(&t.proc, &f);
            return Some(-EBADF);
        }
    }
    Some(r)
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
    if write.is_some() && foreign(t, &f) {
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
