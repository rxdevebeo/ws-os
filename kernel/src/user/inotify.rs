//! `inotify` для файлов выпуска. Пока программа работает, их никто не меняет,
//! поэтому слежение за ними молчит — и это правда. Без него ASP.NET Core
//! отвечает 500 на страницах Razor: `FileSystemWatcher` обходного пути не ищет.
//!
//! За местом, которое меняется (`/data`, `/files`, `/db`, `/tmp`, `/run`,
//! каталоги `writable`), следить нельзя: событий там нет, и вместо тишины программа
//! получает `ENOSYS`, как раньше на `inotify_init`. То же — просьба сообщать
//! только о чтении. Единственное событие — `IN_IGNORED` о снятом слежении: им
//! .NET будит свой поток, чтобы закончить.

use super::poll::Waiters;
use super::{Thread, budget, files, stored};
use crate::sync::IrqMutex;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

const EBADF: i64 = 9;
const ENOMEM: i64 = 12;
const EEXIST: i64 = 17;
const ENOTDIR: i64 = 20;
const EINVAL: i64 = 22;
const ENOSPC: i64 = 28;
const ENOSYS: i64 = 38;
const AT_FDCWD: i64 = -100;

const IN_NONBLOCK: u64 = 0o4000;
const IN_CLOEXEC: u64 = 0o2000000;

/// События об изменениях: всё, кроме `IN_ACCESS`, `IN_OPEN` и
/// `IN_CLOSE_NOWRITE`.
const CHANGES: u32 = 0xfce;
const IN_Q_OVERFLOW: u32 = 0x4000;
const IN_IGNORED: u32 = 0x8000;
const IN_ONLYDIR: u32 = 0x0100_0000;
const IN_DONT_FOLLOW: u32 = 0x0200_0000;
const IN_MASK_CREATE: u32 = 0x1000_0000;
const IN_MASK_ADD: u32 = 0x2000_0000;
/// Все биты, которые принимает `inotify_add_watch`.
const KNOWN: u32 = 0xf700_efff;

/// `struct inotify_event` без имени.
const EVENT: usize = 16;
/// Как `fs.inotify.max_user_watches` в прежних Linux.
const MAX_WATCHES: usize = 8192;
/// Непрочитанных событий, как `max_queued_events`.
const MAX_QUEUED: usize = 16384;
/// Событий за одно чтение: блокировка держится недолго.
const READ_MAX: usize = 64;
/// Куча под одно слежение сверх пути: запись и её место в очереди.
const WATCH_HEAP: u64 = 160;

struct State {
    paths: BTreeMap<Arc<str>, i32>,
    watches: BTreeMap<i32, (Arc<str>, budget::Charge)>,
    last: i32,
    /// Снятые слежения, о которых программа ещё не прочитала, по порядку; −1 —
    /// очередь переполнилась. Дерево, а не кольцо: кольцо росло бы одним
    /// куском в сотни КиБ, а его в куче может не найтись.
    ended: BTreeMap<u64, (i32, Option<budget::Charge>)>,
    /// Номер следующего в `ended`.
    next: u64,
}

pub struct Inotify {
    state: IrqMutex<State>,
    pub waiters: Waiters,
}

impl Inotify {
    fn new() -> Self {
        let state = State {
            paths: BTreeMap::new(),
            watches: BTreeMap::new(),
            last: 0,
            ended: BTreeMap::new(),
            next: 0,
        };
        Self {
            state: IrqMutex::new("inotify", state),
            waiters: Waiters::new(),
        }
    }

    /// Байт к чтению.
    pub fn pending(&self) -> usize {
        self.state.lock().ended.len() * EVENT
    }

    /// События, сколько поместится целиком; 0 — их нет.
    pub fn read(&self, out: &mut [u8]) -> Result<usize, i64> {
        let mut done = 0;
        // Счёт кучи закрывается уже без блокировки.
        let mut freed = Vec::with_capacity(READ_MAX.min(out.len() / EVENT));
        let mut s = self.state.lock();
        if out.len() < EVENT && !s.ended.is_empty() {
            return Err(-EINVAL);
        }
        for to in out.as_chunks_mut::<EVENT>().0.iter_mut().take(READ_MAX) {
            let Some((_, (wd, heap))) = s.ended.pop_first() else {
                break;
            };
            freed.push(heap);
            let mask = if wd < 0 { IN_Q_OVERFLOW } else { IN_IGNORED };
            to.fill(0);
            to[..4].copy_from_slice(&wd.to_le_bytes());
            to[4..8].copy_from_slice(&mask.to_le_bytes());
            done += EVENT;
        }
        drop(s);
        Ok(done)
    }

    fn add(&self, path: String, mask: u32, heap: &Arc<budget::HeapBudget>) -> i64 {
        let mut s = self.state.lock();
        if let Some(&wd) = s.paths.get(path.as_str()) {
            let wd = i64::from(wd);
            return if mask & IN_MASK_CREATE != 0 { -EEXIST } else { wd };
        }
        if s.watches.len() >= MAX_WATCHES || s.last == i32::MAX {
            return -ENOSPC;
        }
        let Some(heap) = heap.charge(WATCH_HEAP + path.len() as u64) else {
            return -ENOMEM;
        };
        s.last += 1;
        let wd = s.last;
        let path: Arc<str> = path.into();
        s.paths.insert(path.clone(), wd);
        s.watches.insert(wd, (path, heap));
        i64::from(wd)
    }

    fn remove(&self, wd: i32) -> i64 {
        {
            let mut s = self.state.lock();
            let Some((path, heap)) = s.watches.remove(&wd) else {
                return -EINVAL;
            };
            s.paths.remove(&path);
            let event = match s.ended.len() {
                n if n < MAX_QUEUED => Some((wd, Some(heap))),
                MAX_QUEUED => Some((-1, None)),
                _ => None,
            };
            if let Some(event) = event {
                let at = s.next;
                s.next += 1;
                s.ended.insert(at, event);
            }
        }
        self.waiters.wake_all();
        0
    }
}

pub fn init(t: &Thread, flags: u64) -> i64 {
    let flags = flags & 0xffff_ffff;
    if flags & !(IN_NONBLOCK | IN_CLOEXEC) != 0 {
        return -EINVAL;
    }
    files::install_object(t, files::FileKind::Inotify(Inotify::new()), flags as u32)
}

fn with(t: &Thread, fd: u64, f: impl FnOnce(&Inotify) -> i64) -> i64 {
    match files::get(t, fd).as_deref().map(|f| &f.kind) {
        Some(files::FileKind::Inotify(i)) => f(i),
        Some(_) => -EINVAL,
        None => -EBADF,
    }
}

pub fn add(t: &Thread, fd: u64, path: u64, mask: u64) -> i64 {
    let mask = mask as u32;
    if mask == 0 || mask & !KNOWN != 0 {
        return -EINVAL;
    }
    with(t, fd, |i| {
        if mask & IN_MASK_ADD != 0 && mask & IN_MASK_CREATE != 0 {
            return -EINVAL;
        }
        match place(t, path, mask) {
            Ok(path) => i.add(path, mask, &t.proc.heap),
            Err(e) => e,
        }
    })
}

/// Путь, за которым следить можно.
fn place(t: &Thread, path: u64, mask: u32) -> Result<String, i64> {
    let follow = mask & IN_DONT_FOLLOW == 0;
    let path = files::read_path(t, path)?;
    // Секреты и файлы ядра меняются сами.
    if own(&path) {
        return refused(t, &path);
    }
    let path = files::absolute(t, AT_FDCWD, &path)?;
    let (full, dir) = match stored::place(t, &path, follow)? {
        Some(place) => {
            stored::stat(&place)?;
            return refused(t, &path);
        }
        None => files::whereabouts(t, &path, follow)?,
    };
    if mask & IN_ONLYDIR != 0 && !dir {
        return Err(-ENOTDIR);
    }
    if mask & CHANGES == 0 || own(&full) || files::passing(t, &full) || files::in_data(&full) {
        return refused(t, &full);
    }
    Ok(full)
}

/// Файлы, которые показывает само ядро.
fn own(path: &str) -> bool {
    files::may_be_synthetic(path) || files::may_be_synthetic(&alloc::format!("{path}/"))
}

/// Слежения нет: одна строка на процесс, чтобы причина нашлась.
fn refused(t: &Thread, path: &str) -> Result<String, i64> {
    if !t.proc.watch_refused.swap(true, Ordering::Relaxed) {
        log_quoting!(
            "user",
            "{}[{}]: inotify: cannot watch {path}: changes are reported for files of the release only",
            t.proc.name,
            t.proc.pid
        );
    }
    Err(-ENOSYS)
}

pub fn remove(t: &Thread, fd: u64, wd: u64) -> i64 {
    with(t, fd, |i| i.remove(wd as i32))
}

