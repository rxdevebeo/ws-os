//! Системные вызовы Linux x86-64: номер в rax, аргументы в rdi, rsi, rdx,
//! r10, r8, r9, результат в rax (отрицательный errno при ошибке).

use super::files::EACCES;
use super::uaddr::{Pages, UserAddr, round_up};
use super::vm::{Prot, VmError};
use super::changes;
use super::{Process, Thread, exhausted, files, futex, inotify, io, itimer, pi, poll, posix_timer, signal, socket, stored, timerfd};
use crate::timer::sleep_until;
use crate::{clock, time};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use embassy_futures::select::{Either, select};

pub const ENOSYS: i64 = 38;
pub const EFAULT: i64 = 14;
pub const EINVAL: i64 = 22;
pub const ENOMEM: i64 = 12;
pub const EEXIST: i64 = 17;
const EOVERFLOW: i64 = 75;
pub const EAGAIN: i64 = 11;
pub const ETIMEDOUT: i64 = 110;
pub const EINTR: i64 = 4;

const SYS_READ: u64 = 0;
const SYS_WRITE: u64 = 1;
const SYS_OPEN: u64 = 2;
const SYS_CLOSE: u64 = 3;
const SYS_STAT: u64 = 4;
const SYS_FSTAT: u64 = 5;
const SYS_STATFS: u64 = 137;
const SYS_FSTATFS: u64 = 138;
const SYS_LISTXATTR: u64 = 194;
const SYS_LLISTXATTR: u64 = 195;
const SYS_FLISTXATTR: u64 = 196;
const SYS_LSTAT: u64 = 6;
const SYS_LSEEK: u64 = 8;
const SYS_IOCTL: u64 = 16;
const SYS_PREAD64: u64 = 17;
const SYS_READV: u64 = 19;
const SYS_WRITEV: u64 = 20;
const SYS_ACCESS: u64 = 21;
const SYS_DUP: u64 = 32;
const SYS_DUP2: u64 = 33;
const SYS_FCNTL: u64 = 72;
const SYS_FLOCK: u64 = 73;
const SYS_PREADV: u64 = 295;
const SYS_PWRITEV: u64 = 296;
const SYS_PREADV2: u64 = 327;
const SYS_PWRITEV2: u64 = 328;
const SYS_GETCWD: u64 = 79;
const SYS_CHDIR: u64 = 80;
const SYS_FCHDIR: u64 = 81;
const SYS_READLINK: u64 = 89;
const SYS_GETDENTS64: u64 = 217;
const SYS_OPENAT: u64 = 257;
const SYS_NEWFSTATAT: u64 = 262;
const SYS_READLINKAT: u64 = 267;
const SYS_FACCESSAT: u64 = 269;
const SYS_DUP3: u64 = 292;
const SYS_GETRANDOM: u64 = 318;
const SYS_STATX: u64 = 332;
const SYS_CLOSE_RANGE: u64 = 436;
const SYS_FACCESSAT2: u64 = 439;
const AT_FDCWD: i64 = -100;
const EPERM: i64 = 1;
const ESRCH: i64 = 3;
const EDEADLK: i64 = 35;

/// Аргумент типа `int`: значимы только младшие 32 бита регистра, старшие
/// программа вправе оставить любыми (`AT_FDCWD` приходит и как `0xffffff9c`).
fn int(arg: u64) -> i64 {
    i64::from(arg as i32)
}
const SYS_RT_SIGACTION: u64 = 13;
const SYS_RT_SIGPROCMASK: u64 = 14;
const SYS_UNAME: u64 = 63;
const SYS_UMASK: u64 = 95;
const SYS_GETRLIMIT: u64 = 97;
const SYS_SYSINFO: u64 = 99;
const SYS_GETUID: u64 = 102;
const SYS_GETGID: u64 = 104;
const SYS_GETEUID: u64 = 107;
const SYS_GETEGID: u64 = 108;
const SYS_GETRESUID: u64 = 118;
const SYS_GETRESGID: u64 = 120;
const SYS_SIGALTSTACK: u64 = 131;
const SYS_SETITIMER: u64 = 38;
const SYS_TIMER_CREATE: u64 = 222;
const SYS_TIMER_SETTIME: u64 = 223;
const SYS_TIMER_DELETE: u64 = 226;
const SYS_PRCTL: u64 = 157;
const SYS_SCHED_GETPARAM: u64 = 143;
const SYS_SCHED_GETSCHEDULER: u64 = 145;
const SYS_SCHED_SETAFFINITY: u64 = 203;
const SYS_SCHED_GETAFFINITY: u64 = 204;
const SYS_GETCPU: u64 = 309;
const SYS_SET_ROBUST_LIST: u64 = 273;
const SYS_PRLIMIT64: u64 = 302;
const SYS_RSEQ: u64 = 334;
const SYS_GETRUSAGE: u64 = 98;
const SYS_RENAME: u64 = 82;
const SYS_MKDIR: u64 = 83;
const SYS_RMDIR: u64 = 84;
const SYS_UNLINK: u64 = 87;
const SYS_MKDIRAT: u64 = 258;
const SYS_UNLINKAT: u64 = 263;
const SYS_RENAMEAT: u64 = 264;
const SYS_RENAMEAT2: u64 = 316;
const SYS_PWRITE64: u64 = 18;
const SYS_FSYNC: u64 = 74;
const SYS_FDATASYNC: u64 = 75;
const SYS_TRUNCATE: u64 = 76;
const SYS_FTRUNCATE: u64 = 77;
const SYS_CREAT: u64 = 85;
const SYS_LINK: u64 = 86;
const SYS_SYMLINK: u64 = 88;
const SYS_CHMOD: u64 = 90;
const SYS_FCHMOD: u64 = 91;
const SYS_CHOWN: u64 = 92;
const SYS_FCHOWN: u64 = 93;
const SYS_LCHOWN: u64 = 94;
const SYS_UTIME: u64 = 132;
const SYS_SYNC: u64 = 162;
const SYS_UTIMES: u64 = 235;
const SYS_FCHOWNAT: u64 = 260;
const SYS_LINKAT: u64 = 265;
const SYS_SYMLINKAT: u64 = 266;
const SYS_FCHMODAT: u64 = 268;
const SYS_UTIMENSAT: u64 = 280;
const SYS_FADVISE64: u64 = 221;
const SYS_READAHEAD: u64 = 187;
const SYS_FALLOCATE: u64 = 285;
const SYS_SYNCFS: u64 = 306;
const SYS_FCHMODAT2: u64 = 452;
const SYS_EPOLL_CREATE: u64 = 213;
const SYS_EPOLL_WAIT: u64 = 232;
const SYS_EPOLL_CTL: u64 = 233;
const SYS_EPOLL_PWAIT: u64 = 281;
const SYS_INOTIFY_INIT: u64 = 253;
const SYS_INOTIFY_ADD_WATCH: u64 = 254;
const SYS_INOTIFY_RM_WATCH: u64 = 255;
const SYS_INOTIFY_INIT1: u64 = 294;
const SYS_TIMERFD_CREATE: u64 = 283;
const SYS_EVENTFD: u64 = 284;
const SYS_TIMERFD_SETTIME: u64 = 286;
const SYS_TIMERFD_GETTIME: u64 = 287;
const SYS_EVENTFD2: u64 = 290;
const SYS_EPOLL_CREATE1: u64 = 291;
const SYS_EPOLL_PWAIT2: u64 = 441;
const SYS_MMAP: u64 = 9;
const SYS_MPROTECT: u64 = 10;
const SYS_MUNMAP: u64 = 11;
const SYS_BRK: u64 = 12;
const SYS_MSYNC: u64 = 26;
const SYS_MINCORE: u64 = 27;
const SYS_MADVISE: u64 = 28;
const SYS_SCHED_YIELD: u64 = 24;
const SYS_NANOSLEEP: u64 = 35;
const SYS_GETPID: u64 = 39;
const SYS_CLONE: u64 = 56;
const SYS_EXIT: u64 = 60;
const SYS_GETTIMEOFDAY: u64 = 96;
const SYS_GETPPID: u64 = 110;
const SYS_ARCH_PRCTL: u64 = 158;
const SYS_GETTID: u64 = 186;
const SYS_TIME: u64 = 201;
const SYS_FUTEX: u64 = 202;
const SYS_SET_TID_ADDRESS: u64 = 218;
const SYS_CLOCK_GETTIME: u64 = 228;
const SYS_CLOCK_GETRES: u64 = 229;
const SYS_CLOCK_NANOSLEEP: u64 = 230;
const SYS_EXIT_GROUP: u64 = 231;
const SYS_CLONE3: u64 = 435;
const SYS_SOCKET: u64 = 41;
const SYS_SOCKETPAIR: u64 = 53;
const SYS_PIPE: u64 = 22;
const SYS_PIPE2: u64 = 293;
const SYS_CONNECT: u64 = 42;
const SYS_ACCEPT: u64 = 43;
const SYS_SENDTO: u64 = 44;
const SYS_RECVFROM: u64 = 45;
const SYS_SENDMSG: u64 = 46;
const SYS_RECVMSG: u64 = 47;
const SYS_SHUTDOWN: u64 = 48;
const SYS_BIND: u64 = 49;
const SYS_LISTEN: u64 = 50;
const SYS_GETSOCKNAME: u64 = 51;
const SYS_GETPEERNAME: u64 = 52;
const SYS_SETSOCKOPT: u64 = 54;
const SYS_GETSOCKOPT: u64 = 55;
const SYS_ACCEPT4: u64 = 288;
const SYS_RT_SIGRETURN: u64 = 15;
const SYS_KILL: u64 = 62;
const SYS_RT_SIGPENDING: u64 = 127;
const SYS_RT_SIGTIMEDWAIT: u64 = 128;
const SYS_SELECT: u64 = 23;
const SYS_PSELECT6: u64 = 270;
const SYS_RT_SIGSUSPEND: u64 = 130;
const SYS_PAUSE: u64 = 34;
const SYS_TKILL: u64 = 200;
const SYS_TGKILL: u64 = 234;
const SYS_SENDMMSG: u64 = 307;
const SYS_RECVMMSG: u64 = 299;
const SYS_SENDFILE: u64 = 40;
const SYS_SPLICE: u64 = 275;
const SYS_COPY_FILE_RANGE: u64 = 326;
const SYS_POLL: u64 = 7;
const SYS_PPOLL: u64 = 271;
const SYS_MREMAP: u64 = 25;
const SYS_MEMBARRIER: u64 = 324;

const ARCH_SET_FS: u64 = 0x1002;
const ARCH_GET_FS: u64 = 0x1003;

/// Число вызовов процесса по номерам (для лога при выходе: что программа
/// делает чаще всего, например крутится ли в цикле опроса).
pub struct Counts([core::sync::atomic::AtomicU64; 512]);

impl Counts {
    pub const fn new() -> Self {
        Self([const { core::sync::atomic::AtomicU64::new(0) }; 512])
    }

    pub fn count(&self, nr: u64) {
        if let Some(c) = self.0.get(nr as usize) {
            c.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
    }

    pub fn get(&self, nr: u64) -> u64 {
        self.0
            .get(nr as usize)
            .map_or(0, |c| c.load(core::sync::atomic::Ordering::Relaxed))
    }

    /// Номера всех вызовов, которые делал процесс, по возрастанию.
    pub fn used(&self) -> alloc::string::String {
        use core::fmt::Write as _;
        let mut out = alloc::string::String::new();
        for (nr, c) in self.0.iter().enumerate() {
            if c.load(core::sync::atomic::Ordering::Relaxed) > 0 {
                let _ = write!(out, "{nr} ");
            }
        }
        out
    }

    /// Самые частые вызовы и отдельно сигнальные: их мало, но важно видеть.
    pub fn summary(&self, n: usize) -> alloc::string::String {
        let [tgkill, tkill, suspend, ret] =
            [234, 200, 130, 15].map(|n: usize| self.0[n].load(core::sync::atomic::Ordering::Relaxed));
        alloc::format!(
            "{} (tgkill {tgkill}, tkill {tkill}, rt_sigsuspend {suspend}, rt_sigreturn {ret})",
            self.top(n)
        )
    }

    /// Самые частые вызовы: «номер×число» через пробел.
    pub fn top(&self, n: usize) -> alloc::string::String {
        use core::fmt::Write as _;
        use core::sync::atomic::Ordering::Relaxed;
        let mut all: Vec<(usize, u64)> = self
            .0
            .iter()
            .enumerate()
            .map(|(i, c)| (i, c.load(Relaxed)))
            .filter(|&(_, c)| c > 0)
            .collect();
        all.sort_by_key(|e| core::cmp::Reverse(e.1));
        let mut out = alloc::string::String::new();
        for (nr, c) in all.into_iter().take(n) {
            let _ = write!(out, "{}{nr}x{c}", if out.is_empty() { "" } else { " " });
        }
        out
    }
}

/// Вызов соединяет или шлёт.
pub fn connects(nr: u64) -> bool {
    matches!(nr, SYS_CONNECT | SYS_SENDTO | SYS_SENDMSG | SYS_SENDMMSG)
}

pub async fn dispatch(t: &mut Thread) {
    let g = &t.ctx.gprs;
    let (nr, a0, a1, a2, a3, a4, a5) = (g.rax, g.rdi, g.rsi, g.rdx, g.r10, g.r8, g.r9);
    // Передача между файлами ждёт диск и сокет, а номера за это время могут
    // перейти к другим файлам.
    match nr {
        SYS_SENDFILE => {
            files::pin(t, a0);
            files::pin(t, a1);
        }
        SYS_COPY_FILE_RANGE | SYS_SPLICE => {
            files::pin(t, a0);
            files::pin(t, a2);
        }
        _ => {}
    }
    // Вызовы с именем файла: недописанный файл `/files` — сначала дождаться.
    const CWD: u64 = -100i64 as u64;
    match nr {
        SYS_OPEN | SYS_STAT | SYS_LSTAT | SYS_ACCESS | SYS_UNLINK | SYS_TRUNCATE | SYS_LISTXATTR
        | SYS_LLISTXATTR => {
            stored::settle(t, CWD, a0).await;
        }
        SYS_RENAME => {
            stored::settle(t, CWD, a0).await;
            stored::settle(t, CWD, a1).await;
        }
        SYS_OPENAT | SYS_NEWFSTATAT | SYS_STATX | SYS_FACCESSAT | SYS_FACCESSAT2
        | SYS_UNLINKAT | SYS_FCHMODAT => stored::settle(t, a0, a1).await,
        SYS_RENAMEAT | SYS_RENAMEAT2 => {
            stored::settle(t, a0, a1).await;
            stored::settle(t, a2, a3).await;
        }
        SYS_GETDENTS64 => stored::settle_dir(t, a0).await,
        _ => {}
    }
    // Память и длина файла меняются порциями, и между ними поток уступает
    // процессор. Брошенный посередине вызов начался бы заново на том, что уже
    // изменено: `mremap` потерял бы перенесённое, усечение — остаток. В Linux
    // сигнал эти вызовы тоже не прерывает.
    const O_TRUNC: u64 = 0o1000;
    if match nr {
        SYS_MMAP | SYS_MUNMAP | SYS_MPROTECT | SYS_MREMAP | SYS_BRK | SYS_MADVISE => true,
        SYS_TRUNCATE | SYS_FTRUNCATE | SYS_FALLOCATE | SYS_CREAT => true,
        SYS_OPEN => a1 & O_TRUNC != 0,
        SYS_OPENAT => a2 & O_TRUNC != 0,
        _ => false,
    } {
        t.sig.shield(true);
    }
    let on_db = match t.proc.policy.db {
        Some(_) => db_call(t, nr, [a0, a1, a2, a3, a4, a5]).await,
        None => None,
    };
    match nr {
        SYS_READ | SYS_READV | SYS_LSEEK => settled(t, Some(a0), None).await,
        SYS_PREADV2 if a3 as i64 == -1 => settled(t, Some(a0), None).await,
        SYS_FTRUNCATE | SYS_FALLOCATE => settled(t, None, Some(a0)).await,
        _ => {}
    }
    let ret: i64 = match nr {
        _ if let Some(r) = on_db => r,
        SYS_READ | SYS_READV | SYS_PREAD64 | SYS_PREADV
            if let Some(parts) = long_read(t, a0, a1, a2, matches!(nr, SYS_READ | SYS_PREAD64)) =>
        {
            let at = matches!(nr, SYS_PREAD64 | SYS_PREADV).then_some(a3);
            read_file(t, a0, &parts, at).await
        }
        SYS_PREADV2 if a5 == 0 && let Some(parts) = long_read(t, a0, a1, a2, false) => {
            read_file(t, a0, &parts, (a3 as i64 != -1).then_some(a3)).await
        }
        SYS_READ | SYS_PREAD64 | SYS_READV | SYS_PREADV | SYS_PREADV2 if stored::readable(t, a0) => {
            stored_read(t, nr, a0, a1, a2, a3, a5).await
        }
        SYS_READ => blocking(t, a0, poll::EPOLLIN, |t| files::read(t, a0, a1, a2, None)).await,
        SYS_PREAD64 => files::read(t, a0, a1, a2, Some(a3)),
        SYS_WRITE => write(t, a0, a1, a2, None).await,
        // Блокирующий сокет или eventfd ждут, как в read/write (раньше — EAGAIN).
        SYS_READV => {
            blocking(t, a0, poll::EPOLLIN, |t| {
                files::readv_writev(t, a0, a1, a2, false, None)
            })
            .await
        }
        SYS_WRITEV | SYS_PWRITEV if let Some(f) = stored::draft(t, a0) => {
            stored::writev(t, &f, a1, a2, (nr == SYS_PWRITEV).then_some(a3)).await
        }
        SYS_PWRITEV2 if a5 == 0 && let Some(f) = stored::draft(t, a0) => {
            stored::writev(t, &f, a1, a2, (a3 as i64 != -1).then_some(a3)).await
        }
        SYS_WRITEV | SYS_PWRITEV if files::in_memory(t, a0) => {
            write_parts(t, a0, a1, a2, (nr == SYS_PWRITEV).then_some(a3)).await
        }
        SYS_PWRITEV2 if a5 == 0 && files::in_memory(t, a0) => {
            write_parts(t, a0, a1, a2, (a3 as i64 != -1).then_some(a3)).await
        }
        SYS_WRITEV => {
            blocking(t, a0, poll::EPOLLOUT, |t| {
                files::readv_writev(t, a0, a1, a2, true, None)
            })
            .await
        }
        SYS_PREADV => files::readv_writev(t, a0, a1, a2, false, Some(a3)),
        SYS_PWRITEV => files::readv_writev(t, a0, a1, a2, true, Some(a3)),
        // Флаги RWF_* (a5) не поддерживаются; позиция -1 — текущая.
        SYS_PREADV2 | SYS_PWRITEV2 if a5 != 0 => -files::EOPNOTSUPP,
        SYS_PREADV2 | SYS_PWRITEV2 => {
            let at = (a3 as i64 != -1).then_some(a3);
            files::readv_writev(t, a0, a1, a2, nr == SYS_PWRITEV2, at)
        }
        SYS_OPEN => files::openat(t, AT_FDCWD, a0, a1, a2).await,
        SYS_OPENAT => files::openat(t, int(a0), a1, a2, a3).await,
        // creat = open(O_CREAT | O_WRONLY | O_TRUNC)
        SYS_CREAT => files::openat(t, AT_FDCWD, a0, 0o1101, a1).await,
        SYS_PWRITE64 => write(t, a0, a1, a2, Some(a3)).await,
        SYS_SENDFILE if let Some(f) = stored::draft(t, a0) => {
            stored::copy(t, a1, a2, &f, 0, a3).await
        }
        SYS_SENDFILE => loop {
            let cap = admit(t, a0).await.min(stored::transfer_step(t, a1));
            let source = stored::hold_source(t, a1, a2, a3.min(cap)).await;
            let mut asked = false;
            let r = loop {
                settled(t, Some(a1), Some(a0)).await;
                let r = blocking(t, a0, poll::EPOLLOUT, |t| {
                    files::sendfile(t, a0, a1, a2, a3.min(cap))
                })
                .await;
                if !make_room(t, a0, r, &mut asked).await {
                    break r;
                }
            };
            if let Some(r) = source.checked(r) {
                break r;
            }
        },
        SYS_COPY_FILE_RANGE if a5 == 0 && let Some(f) = stored::draft(t, a2) => {
            stored::copy(t, a0, a1, &f, a3, a4).await
        }
        SYS_COPY_FILE_RANGE => loop {
            let cap = admit(t, a2).await.min(stored::transfer_step(t, a0));
            let source = stored::hold_source(t, a0, a1, a4.min(cap)).await;
            let mut asked = false;
            let r = loop {
                settled(t, Some(a0), Some(a2)).await;
                let r = files::copy_file_range(t, a0, a1, a2, a3, a4.min(cap), a5);
                if !make_room(t, a2, r, &mut asked).await {
                    break r;
                }
            };
            if let Some(r) = source.checked(r) {
                break r;
            }
        },
        SYS_SPLICE => loop {
            let len = a4.min(stored::transfer_step(t, a0));
            let source = stored::hold_source(t, a0, a1, len).await;
            let r = splice(t, a0, a1, a2, a3, len, a5).await;
            if let Some(r) = source.checked(r) {
                break r;
            }
        },
        SYS_CLOSE if t.proc.policy.files.is_some() => stored::close(t, a0).await,
        SYS_CLOSE => files::close(t, a0),
        SYS_CLOSE_RANGE => match files::close_range(t, a0, a1, a2) {
            Ok(closed) => {
                stored::closed(t, closed).await;
                0
            }
            Err(e) => e,
        },
        SYS_STAT => files::fstatat(t, AT_FDCWD, a0, a1, 0),
        SYS_LSTAT => files::fstatat(t, AT_FDCWD, a0, a1, 0x100),
        SYS_FSTAT => files::fstat(t, a0, a1),
        SYS_STATFS => files::statfs(t, a0, a1),
        SYS_FSTATFS => files::fstatfs(t, a0, a1),
        SYS_LISTXATTR => files::listxattr(t, a0, true),
        SYS_LLISTXATTR => files::listxattr(t, a0, false),
        SYS_FLISTXATTR => files::flistxattr(t, a0),
        SYS_NEWFSTATAT => files::fstatat(t, int(a0), a1, a2, a3),
        SYS_STATX => files::statx(t, int(a0), a1, a2, a3, a4),
        SYS_LSEEK => files::lseek(t, a0, a1 as i64, a2),
        SYS_ACCESS => files::faccessat(t, AT_FDCWD, a0, a1),
        SYS_FACCESSAT | SYS_FACCESSAT2 => files::faccessat(t, int(a0), a1, a2),
        SYS_READLINK => files::readlinkat(t, AT_FDCWD, a0, a1, a2),
        SYS_READLINKAT => files::readlinkat(t, int(a0), a1, a2, a3),
        SYS_GETDENTS64 => files::getdents64(t, a0, a1, a2),
        SYS_GETCWD => files::getcwd(t, a0, a1),
        SYS_CHDIR => files::chdir(t, a0),
        SYS_FCHDIR => files::fchdir(t, a0),
        SYS_DUP => files::dup(t, a0, None, false),
        SYS_DUP2 => dup_to(t, a0, a1, false).await,
        // dup3 на тот же номер — EINVAL (Linux), а не тихий dup2.
        SYS_DUP3 if a0 == a1 => -EINVAL,
        SYS_DUP3 if a2 as u32 & !0o2000000 != 0 => -EINVAL,
        SYS_DUP3 => dup_to(t, a0, a1, a2 & 0o2000000 != 0).await,
        SYS_FCNTL => match super::locks::fcntl(t, a0, a1, a2).await {
            Some(r) => r,
            None => files::fcntl(t, a0, a1, a2),
        },
        SYS_FLOCK => super::locks::flock(t, a0, a1).await,
        SYS_IOCTL => files::ioctl(t, a0, a1, a2),
        SYS_GETRANDOM => getrandom(t, a0, a1, a2),
        SYS_GETRUSAGE => getrusage(t, a0 as i32, a1),
        SYS_SETITIMER => itimer::setitimer(t, a0 as i32, a1, a2),
        SYS_TIMER_CREATE => posix_timer::create(t, a0, a1, a2),
        SYS_TIMER_SETTIME => posix_timer::settime(t, a0, a1, a2, a3),
        SYS_TIMER_DELETE => posix_timer::delete(t, a0),
        SYS_MKDIR => files::mkdirat(t, AT_FDCWD, a0, a1),
        SYS_MKDIRAT => files::mkdirat(t, int(a0), a1, a2),
        SYS_UNLINK => files::unlinkat(t, AT_FDCWD, a0, 0),
        SYS_RMDIR => files::unlinkat(t, AT_FDCWD, a0, 0x200),
        SYS_UNLINKAT => files::unlinkat(t, int(a0), a1, a2 & 0xffff_ffff),
        SYS_RENAME => files::renameat(t, AT_FDCWD, a0, AT_FDCWD, a1, 0),
        SYS_RENAMEAT => files::renameat(t, int(a0), a1, int(a2), a3, 0),
        SYS_RENAMEAT2 => files::renameat(t, int(a0), a1, int(a2), a3, a4),
        SYS_SYMLINK => files::symlinkat(t, a0, AT_FDCWD, a1),
        SYS_SYMLINKAT => files::symlinkat(t, a0, int(a1), a2),
        SYS_LINK => files::linkat(t, (AT_FDCWD, a0), (AT_FDCWD, a1), 0).await,
        SYS_LINKAT => files::linkat(t, (int(a0), a1), (int(a2), a3), a4 & 0xffff_ffff).await,
        SYS_TRUNCATE => files::truncate(t, a0, a1).await,
        SYS_FTRUNCATE => files::ftruncate(t, a0, a1).await,
        SYS_CHMOD => files::fchmodat(t, AT_FDCWD, a0, a1, 0),
        SYS_FCHMODAT => files::fchmodat(t, int(a0), a1, a2, 0),
        SYS_FCHMODAT2 => files::fchmodat(t, int(a0), a1, a2, a3 & 0xffff_ffff),
        SYS_FCHMOD => files::fchmod(t, a0, a1),
        // Файлы в памяти; том /data (этап 10) фиксируется на диск целиком —
        // возврат после сброса кэша диска. Без тома — сбрасывать нечего.
        SYS_FSYNC | SYS_FDATASYNC | SYS_SYNCFS if files::get(t, a0).is_none() => -files::EBADF,
        SYS_FSYNC | SYS_FDATASYNC | SYS_SYNC | SYS_SYNCFS => {
            let stored = match nr {
                SYS_SYNC => None,
                _ => stored::sync(t, a0).await,
            };
            match stored {
                Some(r) => r,
                None if nr != SYS_SYNC && !files::on_volume(t, a0) => 0,
                None => sync(t).await.err().unwrap_or(0),
            }
        }
        // Владелец один (root).
        SYS_FCHOWN => files::fchown(t, a0),
        SYS_CHOWN | SYS_LCHOWN | SYS_FCHOWNAT => 0,
        SYS_UTIMENSAT => {
            files::utimens(t, int(a0), a1, a2, a3 & 0xffff_ffff, files::TimeFormat::Timespec)
        }
        SYS_UTIMES => files::utimens(t, AT_FDCWD, a0, a1, 0, files::TimeFormat::Timeval),
        SYS_UTIME => files::utimens(t, AT_FDCWD, a0, a1, 0, files::TimeFormat::Seconds),
        SYS_FALLOCATE => files::fallocate(t, a0, a1, a2, a3),
        SYS_FADVISE64 => files::fadvise(t, a0, a2, a3),
        SYS_READAHEAD => files::readahead(t, a0),
        SYS_EVENTFD => files::install_object(
            t,
            files::FileKind::EventFd(poll::EventFd::new(a0, false)),
            0,
        ),
        SYS_EVENTFD2 => files::install_object(
            t,
            files::FileKind::EventFd(poll::EventFd::new(a0, a1 & 1 != 0)),
            (a1 & !1) as u32,
        ),
        SYS_INOTIFY_INIT => inotify::init(t, 0),
        SYS_INOTIFY_INIT1 => inotify::init(t, a0),
        SYS_INOTIFY_ADD_WATCH => inotify::add(t, a0, a1, a2),
        SYS_INOTIFY_RM_WATCH => inotify::remove(t, a0, a1),
        SYS_TIMERFD_CREATE => timerfd::create(t, a0, a1),
        SYS_TIMERFD_SETTIME => timerfd::settime(t, a0, a1, a2, a3),
        SYS_TIMERFD_GETTIME => timerfd::gettime(t, a0, a1),
        SYS_EPOLL_CREATE if a0 as i32 <= 0 => -EINVAL,
        SYS_EPOLL_CREATE1 if a0 & !0o2000000 != 0 => -EINVAL,
        SYS_EPOLL_CREATE => files::install_object(t, files::FileKind::Epoll(poll::Epoll::new()), 0),
        SYS_EPOLL_CREATE1 => {
            files::install_object(t, files::FileKind::Epoll(poll::Epoll::new()), a0 as u32)
        }
        SYS_EPOLL_CTL => epoll_ctl(t, a0, a1, a2, a3),
        SYS_EPOLL_WAIT | SYS_EPOLL_PWAIT => {
            let timeout = if (a3 as i32) < 0 {
                None
            } else {
                Some(u64::from(a3 as u32) * 1000)
            };
            let (set, size) = if nr == SYS_EPOLL_PWAIT { (a4, a5) } else { (0, 0) };
            epoll_pwait(t, a0, a1, a2, timeout, set, size).await
        }
        SYS_EPOLL_PWAIT2 => match optional_timespec(t, a3) {
            Ok(timeout) => epoll_pwait(t, a0, a1, a2, timeout, a4, a5).await,
            Err(e) => e,
        },
        SYS_SOCKET => socket::socket(t, a0, a1, a2),
        SYS_SOCKETPAIR => socket::socketpair(t, a0, a1, a2, a3),
        SYS_PIPE2 => socket::pipe2(t, a0, a1),
        SYS_PIPE => socket::pipe2(t, a0, 0),
        SYS_BIND => socket::bind(t, a0, a1, a2),
        SYS_LISTEN => socket::listen(t, a0, a1),
        SYS_CONNECT => connect(t, a0, a1, a2).await,
        SYS_SENDMMSG => socket::mmsg(t, a0, a1, a2, true, 0),
        // Тайм-аут (a4) не поддержан: ожидание — как у recvmsg, только первого сообщения.
        SYS_RECVMMSG => {
            blocking_with(t, a0, a3 & socket::MSG_DONTWAIT != 0, false, |t| {
                socket::mmsg(t, a0, a1, a2, false, a3)
            })
            .await
        }
        SYS_POLL => {
            let timeout = if (a2 as i32) < 0 {
                None
            } else {
                Some(u64::from(a2 as u32) * 1000)
            };
            poll_fds(t, a0, a1, timeout).await
        }
        SYS_SELECT => sys_select(t, int(a0), [a1, a2, a3], a4).await,
        SYS_PSELECT6 => pselect6(t, int(a0), [a1, a2, a3], a4, a5).await,
        SYS_PPOLL => match optional_timespec(t, a2) {
            Ok(timeout) => match signal::wait_mask_arg(t, a3, a4) {
                Ok(()) => {
                    let r = poll_fds(t, a0, a1, timeout).await;
                    signal::end_masked(t, r).await
                }
                Err(e) => e,
            },
            Err(e) => e,
        },
        SYS_ACCEPT => {
            accept(t, a0, |t| socket::accept(t, a0, a1, a2, 0)).await
        }
        SYS_ACCEPT4 => {
            accept(t, a0, |t| socket::accept(t, a0, a1, a2, a3)).await
        }
        SYS_RECVFROM => {
            let dontwait = a3 & socket::MSG_DONTWAIT != 0;
            blocking_with(t, a0, dontwait, false, |t| {
                socket::recvfrom(t, a0, a1, a2, a3, a4, a5)
            })
            .await
        }
        SYS_SENDTO => {
            let dontwait = a3 & socket::MSG_DONTWAIT != 0;
            blocking_with(t, a0, dontwait, true, |t| {
                socket::sendto(t, a0, a1, a2, a4, a5)
            })
            .await
        }
        SYS_RECVMSG => {
            blocking_with(t, a0, a2 & socket::MSG_DONTWAIT != 0, false, |t| {
                socket::msg(t, a0, a1, false, a2)
            })
            .await
        }
        SYS_SENDMSG => {
            blocking_with(t, a0, a2 & socket::MSG_DONTWAIT != 0, true, |t| {
                socket::msg(t, a0, a1, true, a2)
            })
            .await
        }
        SYS_SHUTDOWN => socket::shutdown(t, a0, a1),
        SYS_GETSOCKNAME => socket::name(t, a0, a1, a2, false),
        SYS_GETPEERNAME => socket::name(t, a0, a1, a2, true),
        SYS_SETSOCKOPT => socket::setsockopt(t, a0, a1, a2, a3, a4),
        SYS_GETSOCKOPT => socket::getsockopt(t, a0, a1, a2, a3, a4),
        SYS_MMAP => mmap(t, a0, a1, a2, a3, int(a4), a5).await,
        SYS_GETUID | SYS_GETGID | SYS_GETEUID | SYS_GETEGID => 0,
        // Ruby спрашивает перед `system`: с ошибкой здесь он бросает
        // исключение, а без процессов возвращает nil, как без программы.
        SYS_GETRESUID | SYS_GETRESGID => {
            let mut space = t.proc.space.lock();
            let mut put = |at| space.write(at, &0u32.to_le_bytes()).is_ok();
            if put(a0) && put(a1) && put(a2) { 0 } else { -EFAULT }
        }
        SYS_UMASK => i64::from(
            t.proc
                .umask
                .swap(a0 as u32 & 0o777, core::sync::atomic::Ordering::Relaxed),
        ),
        SYS_SET_ROBUST_LIST if a1 != pi::HEAD => -EINVAL,
        SYS_SET_ROBUST_LIST => {
            t.robust_list = a0;
            0
        }
        // rseq не поддерживается: libc работает без него.
        SYS_RSEQ => -ENOSYS,
        SYS_UNAME => uname(t, a0),
        SYS_SYSINFO => sysinfo(t, a0),
        SYS_SCHED_SETAFFINITY => sched_setaffinity(t, a1, a2),
        SYS_SCHED_GETAFFINITY => sched_getaffinity(t, a1, a2),
        SYS_GETCPU => getcpu(t, a0, a1),
        // Все потоки — SCHED_OTHER с приоритетом 0 (libuv спрашивает, чтобы
        // передать их своим потокам).
        SYS_SCHED_GETSCHEDULER => 0,
        SYS_SCHED_GETPARAM => match t.proc.space.lock().write(a1, &0i32.to_le_bytes()) {
            Ok(()) => 0,
            Err(_) => -EFAULT,
        },
        SYS_PRLIMIT64 => prlimit(t, a1, a2, a3),
        SYS_GETRLIMIT => prlimit(t, a0, 0, a1),
        SYS_PRCTL => prctl(t, a0, a1),
        // Сигналы — `user/signal.rs`: действия, маски, доставка через кадр.
        SYS_RT_SIGACTION => signal::sigaction(t, a0, a1, a2),
        SYS_RT_SIGPROCMASK => signal::sigprocmask(t, a0, a1, a2),
        SYS_RT_SIGPENDING => signal::sigpending(t, a0),
        SYS_SIGALTSTACK => signal::sigaltstack(t, a0, a1),
        SYS_RT_SIGTIMEDWAIT if a3 != 8 => -EINVAL,
        SYS_RT_SIGTIMEDWAIT => match optional_timespec(t, a2) {
            Ok(limit) => signal::sigtimedwait(t, a0, a1, limit).await,
            Err(e) => e,
        },
        SYS_RT_SIGSUSPEND => signal::sigsuspend(t, a0).await,
        // Ждёт сигнала с прежней маской.
        SYS_PAUSE => core::future::pending().await,
        SYS_KILL => signal::kill(t, int(a0), a1),
        SYS_TKILL => signal::tgkill(t, None, int(a0), a1),
        SYS_TGKILL => signal::tgkill(t, Some(int(a0)), int(a1), a2),
        SYS_RT_SIGRETURN => match signal::sigreturn(t) {
            Ok(rax) => rax,
            Err(()) => {
                crate::user::crash::thread(t, "killed: bad signal frame", true, None);
                t.proc.exit_group(128 + signal::SIGSEGV as i32);
                t.exited = true;
                0
            }
        },
        SYS_MPROTECT => mprotect(t, a0, a1, a2).await,
        SYS_MREMAP => mremap(t, a0, a1, a2, a3).await,
        SYS_MEMBARRIER => membarrier(t, a0),
        SYS_MUNMAP => munmap(t, a0, a1).await,
        SYS_BRK => brk(t, a0).await,
        SYS_MADVISE => madvise(t, a0, a1, a2).await,
        SYS_MINCORE => mincore(t, a0, a1, a2),
        SYS_MSYNC => match msync(t, a0, a1) {
            // MS_ASYNC: фиксация запрошена, ждать её не нужно.
            Ok(true) if a2 & 1 != 0 => {
                crate::volume::request();
                0
            }
            Ok(true) => sync(t).await.err().unwrap_or(0),
            Ok(false) => 0,
            Err(e) => e,
        },
        SYS_GETPID => t.proc.pid as i64,
        SYS_GETPPID => 0,
        SYS_GETTID => t.tid as i64,
        SYS_SET_TID_ADDRESS => {
            t.clear_child_tid = a0;
            t.tid as i64
        }
        SYS_EXIT => {
            t.proc.state.lock().last_code = a0 as i32;
            t.exited = true;
            0
        }
        SYS_EXIT_GROUP => {
            t.proc.exit_group(a0 as i32);
            t.exited = true;
            0
        }
        SYS_ARCH_PRCTL => match a0 {
            ARCH_SET_FS if UserAddr::new(a1).is_some() => {
                t.ctx.fs_base = a1;
                0
            }
            ARCH_GET_FS => match t.proc.space.lock().write(a1, &t.ctx.fs_base.to_le_bytes()) {
                Ok(()) => 0,
                Err(_) => -EFAULT,
            },
            _ => -EINVAL,
        },
        SYS_CLONE => clone(t, a0, a1, a2, a3, a4),
        SYS_CLONE3 => clone3(t, a0, a1),
        SYS_FUTEX => futex_call(t, a0, a1 as u32, a2 as u32, a3, a4, a5 as u32).await,
        SYS_SCHED_YIELD => {
            super::yield_now().await;
            0
        }
        SYS_NANOSLEEP => match read_timespec(t, a0) {
            Ok(us) => {
                sleep_for(t, us, a1).await;
                0
            }
            Err(e) => e,
        },
        SYS_CLOCK_NANOSLEEP => clock_nanosleep(t, a0, a1, a2, a3).await,
        SYS_CLOCK_GETTIME => match clock_us(t, a0) {
            Some(us) => write_timespec(t, a1, us),
            None => -EINVAL,
        },
        // Точность всех часов — микросекунда (`clock_us`); `res` = NULL
        // допустим. asyncio спрашивает её при создании цикла событий
        // (`time.get_clock_info`).
        SYS_CLOCK_GETRES => match clock_us(t, a0) {
            Some(_) if a1 == 0 => 0,
            Some(_) => write_timespec(t, a1, 1),
            None => -EINVAL,
        },
        SYS_GETTIMEOFDAY => {
            if a0 == 0 {
                0
            } else {
                let us = clock::now_unix_us();
                let mut b = [0u8; 16];
                b[..8].copy_from_slice(&(us / 1_000_000).to_le_bytes());
                b[8..].copy_from_slice(&(us % 1_000_000).to_le_bytes());
                if t.proc.space.lock().write(a0, &b).is_ok() {
                    0
                } else {
                    -EFAULT
                }
            }
        }
        SYS_TIME => {
            let secs = (clock::now_unix_us() / 1_000_000) as i64;
            if a0 != 0 && t.proc.space.lock().write(a0, &secs.to_le_bytes()).is_err() {
                -EFAULT
            } else {
                secs
            }
        }
        wsos_gateway::ring3::SYSCALL if t.proc.is_http() && crate::gateway::ring3::is_transfer(a0) => {
            let read = a0 == wsos_gateway::ring3::Op::Read as u64;
            let copy = &mut |data: &mut [u8]| {
                let mut space = t.proc.space.lock();
                if read {
                    space.write(a2, data).is_ok()
                } else {
                    space.read(a2, data).is_ok()
                }
            };
            let len = a4 as usize;
            crate::gateway::ring3::transfer(&t.proc, read, a1, len, a3 != 0, copy).unwrap_or(-EFAULT)
        }
        wsos_gateway::ring3::SYSCALL if t.proc.is_http() => {
            let mut buf = [0; wsos_gateway::ring3::MAX_BUF];
            let buf = &mut buf[..(a4 as usize).min(wsos_gateway::ring3::MAX_BUF)];
            if t.proc.space.lock().read(a3, buf).is_err() {
                -EFAULT
            } else {
                let (ret, n) = crate::gateway::ring3::call(&t.proc, [a0, a1, a2], buf);
                match t.proc.space.lock().write(a3, &buf[..n]) {
                    Ok(_) => ret,
                    Err(_) => -EFAULT,
                }
            }
        }
        _ => {
            // Один раз на номер (до 511; дальше — общий счётчик): строка
            // говорит разработчику, какого вызова не хватает, и не должна
            // теряться за потоком других номеров.
            static SEEN_NR: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];
            let first = match SEEN_NR.get((nr / 64) as usize) {
                Some(w) => w.fetch_or(1 << (nr % 64), Ordering::Relaxed) & (1 << (nr % 64)) == 0,
                None => call_denied(t),
            };
            if first {
                log!(
                    "user",
                    "{}[{}]: unsupported syscall {nr} ({a0:#x}, {a1:#x}, {a2:#x})",
                    t.proc.name,
                    t.proc.pid
                );
            }
            -ENOSYS
        }
    };
    let ret = durable(t, ret).await;
    t.proc.io.done(nr, ret);
    if ret > 0
        && let Some(i) = io::target(nr)
        && files::lasting(t, [a0, a1, a2][i])
    {
        t.proc.io.stored(ret as u64);
    }
    changes::connected(t, nr, ret);
    if exhausted::matters(ret) {
        exhausted::explain(&t.proc, nr, ret);
    }
    #[cfg(feature = "vm-audit")]
    if matches!(
        nr,
        SYS_MMAP | SYS_MUNMAP | SYS_MPROTECT | SYS_MREMAP | SYS_BRK | SYS_MADVISE | SYS_MSYNC
    ) {
        t.proc.space.lock().audit(nr);
    }
    t.ctx.gprs.rax = ret as u64;
}

/// Тайм-аут из struct timespec по адресу (0 — без тайм-аута), мкс.
fn optional_timespec(t: &Thread, addr: u64) -> Result<Option<u64>, i64> {
    if addr == 0 {
        Ok(None)
    } else {
        read_timespec(t, addr).map(Some)
    }
}

/// Фиксация тома по просьбе программы.
async fn sync(t: &Thread) -> Result<(), i64> {
    // Как в Linux: ожидание диска сигнал не прерывает.
    t.sig.shield(true);
    let _wait = super::pressure::Wait::new(&t.proc.cpu.pressure.disk);
    match t.proc.policy.data.clone() {
        // Только читает: своего на диск не просит, и соседи из-за неё не ждут.
        Some(owner) if !t.proc.policy.data_read_only => crate::volume::sync_for(&owner).await,
        _ => crate::volume::sync().await,
    }
}

/// Итог вызова `ret`: записал в файл, открытый с `O_DSYNC`, — после фиксации
/// тома, как если бы за записью шёл `fdatasync` (файлы `/db` делают это сами).
async fn durable(t: &mut Thread, ret: i64) -> i64 {
    if !core::mem::take(t.durable.get_mut()) || ret <= 0 {
        return ret;
    }
    // Сигнал не превращает сделанную запись в EINTR: повтор записал бы дважды.
    t.written = ret as u64;
    match sync(t).await {
        Ok(()) => ret,
        Err(e) => e,
    }
}

/// Очередь на запись в файл области `/data` (`volume::admit`); возвращает,
/// сколько байт можно записать за раз. Ждёт с тем же файлом, как `blocking`.
async fn admit(t: &mut Thread, fd: u64) -> u64 {
    let Some(owner) = files::data_owner(t, fd) else {
        return u64::MAX;
    };
    files::pin(t, fd);
    {
        let _wait = super::pressure::Wait::new(&t.proc.cpu.pressure.disk);
        crate::volume::admit(&owner).await;
    }
    crate::volume::write_step(&owner).unwrap_or(u64::MAX)
}

/// Запись в `fd` ответила `r`: повторить ли её, дождавшись места удалённых
/// файлов (`volume::make_room`). `asked` — уже ждали, второй раз незачем.
async fn make_room(t: &mut Thread, fd: u64, r: i64, asked: &mut bool) -> bool {
    if r != -crate::fs::ENOSPC || core::mem::replace(asked, true) {
        return false;
    }
    let Some(owner) = files::data_owner(t, fd) else {
        return false;
    };
    let _wait = super::pressure::Wait::new(&t.proc.cpu.pressure.disk);
    crate::volume::make_room(&owner).await
}

/// read, pread64, readv, preadv и preadv2 файла из `/files`.
async fn stored_read(t: &mut Thread, nr: u64, fd: u64, buf: u64, n: u64, at: u64, flags: u64) -> i64 {
    if nr == SYS_PREADV2 && flags != 0 {
        return -files::EOPNOTSUPP;
    }
    let whole = matches!(nr, SYS_READ | SYS_PREAD64);
    let at = match nr {
        SYS_READ | SYS_READV => None,
        SYS_PREADV2 if at as i64 == -1 => None,
        _ if at > i64::MAX as u64 => return -EINVAL,
        _ => Some(at),
    };
    let len = if whole { n } else { stored::iov_total(t, buf, n) };
    files::pin(t, fd);
    let Some(f) = files::get(t, fd) else {
        return -files::EBADF;
    };
    // Общая позиция — за вызовом, пока он ждёт диск.
    let _cursor = match at {
        None => Some(f.turn.lock().await),
        Some(_) => None,
    };
    stored::reading(t, fd, at, len, |t| {
        if whole {
            files::read(t, fd, buf, n, at)
        } else {
            files::readv_writev(t, fd, buf, n, false, at)
        }
    })
    .await
}

/// sendfile из файла `/db` в сокет: порция страниц в памяти, пока сокет берёт
/// её. Ждать диск нельзя прервать, ждать клиента — можно.
async fn send_db(t: &mut Thread, out: u64, from: Arc<files::OpenFile>, ptr: u64, len: u64) -> i64 {
    let Some(to) = files::get(t, out) else {
        return -files::EBADF;
    };
    if let Err(e) = to.check_access(true, false) {
        return e;
    }
    loop {
        let portion = match super::dbfile::portion(t, &from, ptr, len).await {
            Ok(p) => p,
            Err(e) => return e,
        };
        let r = blocking(t, out, poll::EPOLLOUT, |t| {
            portion.send(t, &from, &to, ptr).unwrap_or_else(|e| e)
        })
        .await;
        // Пока ждали клиента, позицию сдвинул другой вызов.
        if r != stored::MOVING {
            return r;
        }
    }
}

/// Вызов над файлом `/db` (`dbfile.rs`); `None` — файл не оттуда.
async fn db_call(t: &mut Thread, nr: u64, [fd, a1, a2, a3, _, a5]: [u64; 6]) -> Option<i64> {
    use super::dbfile::{self, Call};
    let (what, vector, at) = match nr {
        SYS_READ => (Call::Read, false, None),
        SYS_WRITE => (Call::Write, false, None),
        SYS_PREAD64 => (Call::Read, false, Some(a3)),
        SYS_PWRITE64 => (Call::Write, false, Some(a3)),
        SYS_READV => (Call::Read, true, None),
        SYS_WRITEV => (Call::Write, true, None),
        SYS_PREADV => (Call::Read, true, Some(a3)),
        SYS_PWRITEV => (Call::Write, true, Some(a3)),
        // Флаги RWF_* отвергает общий разбор.
        SYS_PREADV2 | SYS_PWRITEV2 if a5 != 0 => return None,
        SYS_PREADV2 => (Call::Read, true, (a3 as i64 != -1).then_some(a3)),
        SYS_PWRITEV2 => (Call::Write, true, (a3 as i64 != -1).then_some(a3)),
        SYS_FSYNC | SYS_FDATASYNC => (Call::Sync, false, None),
        SYS_SYNCFS => return dbfile::sync_store(t, fd).await,
        SYS_SYNC => {
            dbfile::sync_all(t).await;
            return None;
        }
        SYS_SENDFILE if let Some(from) = dbfile::sending(t, fd, a1) => {
            return Some(send_db(t, fd, from, a2, a3).await);
        }
        SYS_SENDFILE | SYS_COPY_FILE_RANGE | SYS_SPLICE => {
            let other = if nr == SYS_SENDFILE { a1 } else { a2 };
            let ours = dbfile::involved(t, fd) || dbfile::involved(t, other);
            return ours.then_some(-EINVAL);
        }
        _ => return None,
    };
    dbfile::call(t, what, fd, (a1, a2), vector, at).await
}

/// splice: ждёт данных на входе, затем места на выходе (не ждёт с
/// SPLICE_F_NONBLOCK; у сокета и канала решает ещё и O_NONBLOCK).
async fn splice(
    t: &mut Thread,
    input: u64,
    in_ptr: u64,
    out: u64,
    out_ptr: u64,
    len: u64,
    flags: u64,
) -> i64 {
    const SPLICE_F_NONBLOCK: u64 = 2;
    let dontwait = flags & SPLICE_F_NONBLOCK != 0;
    let mut asked = false;
    loop {
        // Без ожидания: аргументы проверяются раньше, чем ждут данных.
        let cap = admit(t, out).await.min(len);
        settled(t, Some(input), Some(out)).await;
        let r = files::splice(t, input, in_ptr, out, out_ptr, cap, flags);
        let r = match r {
            files::SPLICE_EMPTY => {
                blocking_with(t, input, dontwait, false, |t| files::splice_ready(t, input)).await
            }
            r if r == -files::EAGAIN => {
                let r = blocking_with(t, out, dontwait, true, |t| {
                    files::splice(t, input, in_ptr, out, out_ptr, cap, flags)
                })
                .await;
                // Вход за это время вычитал другой поток.
                if r != files::SPLICE_EMPTY {
                    return r;
                }
                0
            }
            r if make_room(t, out, r, &mut asked).await => 0,
            r => return r,
        };
        if r < 0 {
            return r;
        }
    }
}

/// Байт за один вызов над файлом, как в Linux.
const MAX_RW: u64 = 0x7fff_f000;
/// Порция копирования: между порциями исполнитель идёт к другим задачам.
const PIECE: u64 = 1 << 20;

/// dup2 и dup3. Недописанный файл `/files`, который был под номером `new`,
/// закрыт этим вызовом.
async fn dup_to(t: &mut Thread, fd: u64, new: u64, cloexec: bool) -> i64 {
    match files::dup_to(t, fd, new, cloexec) {
        Ok(replaced) => {
            if let Some(f) = replaced {
                stored::closed(t, alloc::vec![f]).await;
            }
            new as i64
        }
        Err(e) => e,
    }
}

/// write и pwrite64.
async fn write(t: &mut Thread, fd: u64, buf: u64, len: u64, at: Option<u64>) -> i64 {
    if let Some(f) = stored::draft(t, fd) {
        return stored::write(t, &f, buf, len, at).await;
    }
    if files::in_memory(t, fd) {
        return write_file(t, fd, &[(buf, len)], at).await;
    }
    match at {
        Some(_) => files::write_at(t, fd, buf, len, at),
        None => blocking(t, fd, poll::EPOLLOUT, |t| files::write(t, fd, buf, len)).await,
    }
}

/// writev, pwritev и pwritev2 в файл из памяти.
async fn write_parts(t: &mut Thread, fd: u64, iov: u64, count: u64, at: Option<u64>) -> i64 {
    match stored::iovecs(t, iov, count) {
        Ok(parts) => write_file(t, fd, &parts, at).await,
        Err(e) => e,
    }
}

/// Запись в файл из памяти: порциями, а в `/data` — ещё и под ожиданием
/// соседей, но вызов отвечает за все байты сразу и сигналом не прерывается.
/// Коротких записей в файл программы не ждут: LMDB считает её отказом диска.
/// Другие записи в тот же файл ждут конца вызова, как и вызовы с той же
/// позицией: ни чужих байт внутри, ни дыры на месте оборванного.
async fn write_file(t: &mut Thread, fd: u64, parts: &[(u64, u64)], at: Option<u64>) -> i64 {
    if at.is_some_and(|at| at > i64::MAX as u64) {
        return -EINVAL;
    }
    if parts.iter().all(|&(_, len)| len == 0) {
        return files::write_at(t, fd, 0, 0, at);
    }
    hold_file(t, fd);
    let Some(f) = files::get(t, fd) else {
        return -files::EBADF;
    };
    let _cursor = match at {
        None => Some(f.turn.lock().await),
        Some(_) => None,
    };
    let _file = match &f.kind {
        files::FileKind::Mem(m) => Some(m.turn.lock().await),
        _ => None,
    };
    if let files::FileKind::Mem(m) = &f.kind {
        m.finish_cut().await;
    }
    let mut room = 0;
    let mut asked = false;
    for &(base, len) in parts {
        let len = len.min(MAX_RW - t.written);
        let mut done = 0;
        while done < len {
            if room == 0 {
                if t.written != 0 {
                    super::yield_now().await;
                }
                room = admit(t, fd).await.min(PIECE);
            }
            let piece = room.min(len - done);
            // Позиция не больше i64::MAX, а записано меньше 2 ГиБ.
            let pos = at.map(|a| a + t.written);
            let r = files::write_at(t, fd, base.wrapping_add(done), piece, pos);
            if make_room(t, fd, r, &mut asked).await {
                continue;
            }
            if r < 0 {
                return if t.written == 0 { r } else { t.written as i64 };
            }
            if r == 0 {
                return t.written as i64;
            }
            // Порция записана не вся — чего не хватило, ответит остаток.
            t.written += r as u64;
            done += r as u64;
            room -= r as u64;
            asked = false;
        }
    }
    t.written as i64
}

/// Ждёт вызовы из нескольких порций ([`write_file`], [`read_file`]), которые
/// ведут позицию `cursor` или пишут в `target`. Дальше вызывающий работает без
/// ожидания, и занимать очередь ему незачем.
async fn settled(t: &mut Thread, cursor: Option<u64>, target: Option<u64>) {
    loop {
        let mut waited = false;
        for (fd, writes) in [(cursor, false), (target, true)] {
            let Some((fd, f)) = fd.and_then(|fd| Some((fd, files::get(t, fd)?))) else {
                continue;
            };
            let lock = match &f.kind {
                _ if f.turn.busy() => &f.turn,
                files::FileKind::Mem(m) if writes && m.turn.busy() => &m.turn,
                _ => continue,
            };
            // Пока вызов ждёт, дескриптор могут закрыть: дальше — тот же файл.
            t.pinned.add(fd, &f);
            drop(lock.lock().await);
            waited = true;
        }
        // Хвост брошенного усечения рост файла обнулял бы под замком.
        if let Some(f) = target.and_then(|fd| files::get(t, fd))
            && let files::FileKind::Mem(m) = &f.kind
            && m.cut_short()
        {
            let _turn = m.turn.lock().await;
            m.finish_cut().await;
            waited = true;
        }
        // Пока ждали одну очередь, могли занять другую.
        if !waited {
            return;
        }
    }
}

/// Вызов идёт порциями: до его конца — с тем же файлом и без сигналов.
fn hold_file(t: &mut Thread, fd: u64) {
    files::pin(t, fd);
    t.sig.shield(true);
}

/// Чтение обычного файла, которому мало одной порции: как и запись, целиком.
/// Короткий ответ — только конец файла.
async fn read_file(t: &mut Thread, fd: u64, parts: &[(u64, u64)], at: Option<u64>) -> i64 {
    if at.is_some_and(|at| at > i64::MAX as u64) {
        return -EINVAL;
    }
    hold_file(t, fd);
    let Some(f) = files::get(t, fd) else {
        return -files::EBADF;
    };
    let _cursor = match at {
        None => Some(f.turn.lock().await),
        Some(_) => None,
    };
    let (mut total, mut room) = (0, PIECE);
    for &(base, len) in parts {
        let len = len.min(MAX_RW - total);
        let mut done = 0;
        while done < len {
            if room == 0 {
                super::yield_now().await;
                room = PIECE;
            }
            let piece = room.min(len - done);
            let pos = at.map(|a| a + total);
            let read = |t: &mut Thread| files::read(t, fd, base.wrapping_add(done), piece, pos);
            let r = if stored::readable(t, fd) {
                let r = stored::reading(t, fd, pos, piece, read).await;
                // `stored::hold` свой запрет сигналов снимает.
                t.sig.shield(true);
                r
            } else {
                read(t)
            };
            if r < 0 {
                return if total == 0 { r } else { total as i64 };
            }
            total += r as u64;
            if (r as u64) < piece {
                return total as i64;
            }
            done += piece;
            room -= piece;
        }
    }
    total as i64
}

/// Части чтения, если файл обычный, а просят больше порции ([`read_file`]).
fn long_read(t: &Thread, fd: u64, buf: u64, n: u64, whole: bool) -> Option<Vec<(u64, u64)>> {
    if whole && n <= PIECE || !files::regular(t, fd) {
        return None;
    }
    if whole {
        return Some(alloc::vec![(buf, n)]);
    }
    let parts = stored::iovecs(t, buf, n).ok()?;
    let total: u64 = parts.iter().map(|&(_, len)| len).sum();
    (total > PIECE).then_some(parts)
}

/// Блокирующий read/write: если файл не готов (`EAGAIN`) и открыт без
/// O_NONBLOCK, ждать изменения его готовности и повторить.
async fn blocking(t: &mut Thread, fd: u64, want: u32, op: impl FnMut(&mut Thread) -> i64) -> i64 {
    blocking_with(t, fd, false, want == poll::EPOLLOUT, op).await
}

/// Как `blocking`; `dontwait` — не ждать (MSG_DONTWAIT), `write` — запись
/// (срок SO_SNDTIMEO, иначе SO_RCVTIMEO). Срок сокета вышел — EAGAIN, как в
/// Linux: без него `set_read_timeout` в Rust (DNS клиента ACME) ждал бы
/// ответа вечно.
async fn blocking_with(
    t: &mut Thread,
    fd: u64,
    dontwait: bool,
    write: bool,
    mut op: impl FnMut(&mut Thread) -> i64,
) -> i64 {
    let r = op(t);
    if r != -files::EAGAIN || dontwait {
        return r;
    }
    waiting(t, fd, write, |_| poll::Change::default(), op).await
}

/// `accept` (`op`) в свою очередь: соединение будит один поток из ждущих.
async fn accept(t: &mut Thread, fd: u64, mut op: impl FnMut(&mut Thread) -> i64) -> i64 {
    let r = op(t);
    if r != -files::EAGAIN {
        return r;
    }
    waiting(t, fd, false, poll::Change::in_turn, op).await
}

/// `op` ответил `EAGAIN`: ждать изменения (`change`) и повторять.
async fn waiting(
    t: &mut Thread,
    fd: u64,
    write: bool,
    change: impl FnOnce(&Arc<files::OpenFile>) -> poll::Change,
    op: impl FnMut(&mut Thread) -> i64,
) -> i64 {
    // Ждать и повторять — с тем же файлом: пока вызов ждёт, другой поток мог
    // закрыть дескриптор, и под его номером уже другой файл. Прерванный
    // сигналом вызов сюда не возвращается: `pinned` снимает цикл потока.
    let Some(file) = files::get(t, fd) else {
        return -files::EAGAIN;
    };
    let added = t.pinned.add(fd, &file);
    let r = wait_and_retry(t, &file, write, change(&file), op).await;
    if added {
        t.pinned.remove(fd);
    }
    r
}

/// Ожидание готовности `file` и повтор `op`, пока он отвечает `EAGAIN`.
async fn wait_and_retry(
    t: &mut Thread,
    file: &Arc<files::OpenFile>,
    write: bool,
    mut change: poll::Change,
    mut op: impl FnMut(&mut Thread) -> i64,
) -> i64 {
    let mut deadline = None;
    loop {
        if file.nonblocking() {
            return -files::EAGAIN;
        }
        if deadline.is_none() {
            deadline = Some(
                socket::timeout_us(file, write).map(|us| time::uptime_us().saturating_add(us)),
            );
        }
        let wait = change.wait(core::slice::from_ref(file));
        match deadline.flatten() {
            Some(d) => {
                if let Either::Second(()) = select(wait, sleep_until(d)).await {
                    return -files::EAGAIN;
                }
            }
            None => {
                wait.await;
            }
        }
        if t.proc.exiting() {
            return -EINTR;
        }
        let r = op(t);
        if r != -files::EAGAIN {
            return r;
        }
    }
}

/// connect: у блокирующего TCP-сокета — ожидание установления соединения
/// (не дольше `socket::CONNECT_TIMEOUT_US`).
async fn connect(t: &mut Thread, fd: u64, addr: u64, len: u64) -> i64 {
    let r = socket::connect(t, fd, addr, len);
    if r != -socket::EINPROGRESS {
        return r;
    }
    let Ok(file) = socket::sock(t, fd) else {
        return r;
    };
    if file.nonblocking() {
        return r;
    }
    let mut change = poll::Change::default();
    let deadline = time::uptime_us() + socket::CONNECT_TIMEOUT_US;
    loop {
        if let Some(result) = socket::as_socket(&file).connect_result() {
            return result;
        }
        if t.proc.exiting() {
            return -EINTR;
        }
        let wait = change.wait(core::slice::from_ref(&file));
        if let Either::Second(()) = select(wait, sleep_until(deadline)).await {
            return -socket::ETIMEDOUT;
        }
    }
}

/// poll/ppoll: struct pollfd { fd i32, events i16, revents i16 }. Биты POLL*
/// совпадают с младшими битами EPOLL*. Отрицательный fd пропускается,
/// неизвестный — POLLNVAL.
async fn poll_fds(t: &mut Thread, fds: u64, nfds: u64, timeout_us: Option<u64>) -> i64 {
    if nfds > files::MAX_FDS as u64 {
        return -EINVAL;
    }
    let Some(mut raw) = crate::memory::try_zeroed(nfds as usize * 8) else {
        return -ENOMEM;
    };
    if t.proc.space.lock().read(fds, &mut raw).is_err() {
        return -EFAULT;
    }
    let always = (poll::EPOLLERR | poll::EPOLLHUP) as u16;
    let ready = wait_fds(t, &mut raw, always, timeout_us).await;
    if ready < 0 {
        return ready;
    }
    // Только revents: fd и events программа могла поменять, пока мы ждали;
    // ядро решало по своей копии и чужое не затирает.
    let mut space = t.proc.space.lock();
    for (i, c) in raw.as_chunks::<8>().0.iter().enumerate() {
        if space.write(fds + i as u64 * 8 + 6, &c[6..8]).is_err() {
            return -EFAULT;
        }
    }
    ready
}

const POLLNVAL: u16 = 0x20;

/// Ждёт готовности дескрипторов из `raw` (копия массива `struct pollfd`) и
/// пишет в неё revents. `always` — события, о которых сообщают без спроса: у
/// `poll` это ERR и HUP, у `select` таких нет. Число готовых; 0 — вышел срок.
async fn wait_fds(t: &mut Thread, raw: &mut [u8], always: u16, timeout_us: Option<u64>) -> i64 {
    let mut change = poll::Change::default();
    let started = t.deadline;
    let deadline =
        timeout_us.map(|us| started.unwrap_or_else(|| time::uptime_us().saturating_add(us)));
    // Список живёт, пока поток спит: на программу он и записан.
    let entries = raw.len() / 8;
    let bytes = raw.len() + entries * size_of::<Arc<files::OpenFile>>();
    let Some(_heap) = t.proc.heap.charge(bytes as u64) else {
        return -ENOMEM;
    };
    loop {
        let Some(mut opened) = crate::memory::try_with_capacity(entries) else {
            return -ENOMEM;
        };
        let mut ready = 0;
        let mut pass = poll::Pass::default();
        for e in raw.as_chunks_mut::<8>().0 {
            let fd = i32::from_le_bytes(e[..4].try_into().unwrap());
            let events = u16::from_le_bytes([e[4], e[5]]);
            let revents = if fd < 0 {
                0
            } else {
                match files::get(t, fd as u64) {
                    Some(f) => {
                        let r = poll::readiness(&f, &mut pass) as u16 & (events | always);
                        opened.push(f);
                        r
                    }
                    None => POLLNVAL,
                }
            };
            e[6..].copy_from_slice(&revents.to_le_bytes());
            if revents != 0 {
                ready += 1;
            }
        }
        if ready == 0 && pass.short() {
            return -ENOMEM;
        }
        let expired = deadline.is_some_and(|d| time::uptime_us() >= d);
        if ready > 0 || expired || t.proc.exiting() {
            return ready;
        }
        let wait = change.wait(&opened);
        let all = match deadline {
            None => wait.await,
            Some(d) => !matches!(select(wait, sleep_until(d)).await, Either::First(false)),
        };
        if !all {
            return -ENOMEM;
        }
    }
}

/// select и pselect6 поверх [`wait_fds`]: три битовые карты дескрипторов
/// (чтение, запись, исключения). Срок 0 дескрипторов — сон, так его
/// используют `my_sleep` MariaDB и старые программы.
async fn select_fds(t: &mut Thread, nfds: i64, sets: [u64; 3], timeout_us: Option<u64>) -> i64 {
    /// Какие события ставят бит каждой карты (`POLLIN_SET` и соседние в
    /// Linux). Других select не ждёт: сокет в одной карте записи с HUP без OUT
    /// его не будит, иначе вызов сразу возвращал бы 0.
    const MEANS: [u16; 3] = [0x001 | 0x008 | 0x010, 0x004 | 0x008, 0x002];
    if nfds < 0 {
        return -EINVAL;
    }
    // Дальше предела таблицы открытых дескрипторов нет: Linux тоже режет.
    let nfds = (nfds as usize).min(files::MAX_FDS);
    let words = nfds.div_ceil(64);
    let mut maps = [const { Vec::new() }; 3];
    for (map, &addr) in maps.iter_mut().zip(&sets) {
        let Some(m) = crate::memory::try_zeroed(words * 8) else {
            return -ENOMEM;
        };
        *map = m;
        if addr != 0 && t.proc.space.lock().read(addr, map).is_err() {
            return -EFAULT;
        }
    }
    let has = |map: &[u8], fd: usize| map[fd / 8] & (1 << (fd % 8)) != 0;
    let events = |fd: usize| (0..3).fold(0, |e, k| e | if has(&maps[k], fd) { MEANS[k] } else { 0 });
    let asked = (0..nfds).filter(|&fd| events(fd) != 0).count();
    let Some(mut raw) = crate::memory::try_with_capacity::<u8>(asked * 8) else {
        return -ENOMEM;
    };
    // Ответ — до ожидания: после него событие уже забрано.
    let mut out = [const { Vec::new() }; 3];
    for map in &mut out {
        let Some(m) = crate::memory::try_zeroed(words * 8) else {
            return -ENOMEM;
        };
        *map = m;
    }
    for fd in 0..nfds {
        let events = events(fd);
        if events == 0 {
            continue;
        }
        if files::get(t, fd as u64).is_none() {
            return -files::EBADF;
        }
        raw.extend_from_slice(&(fd as i32).to_le_bytes());
        raw.extend_from_slice(&events.to_le_bytes());
        raw.extend_from_slice(&[0, 0]);
    }
    let ready = wait_fds(t, &mut raw, 0, timeout_us).await;
    if ready < 0 {
        return ready;
    }
    let mut count = 0;
    for e in raw.as_chunks::<8>().0 {
        let fd = i32::from_le_bytes(e[..4].try_into().unwrap()) as usize;
        let got = u16::from_le_bytes([e[6], e[7]]);
        for k in 0..3 {
            if has(&maps[k], fd) && got & MEANS[k] != 0 {
                out[k][fd / 8] |= 1 << (fd % 8);
                count += 1;
            }
        }
    }
    let mut space = t.proc.space.lock();
    for (map, &addr) in out.iter().zip(&sets) {
        if addr != 0 && space.write(addr, map).is_err() {
            return -EFAULT;
        }
    }
    count
}

/// select: срок — `struct timeval`, в него пишется остаток.
async fn sys_select(t: &mut Thread, nfds: i64, sets: [u64; 3], tv: u64) -> i64 {
    let mut limit = None;
    if tv != 0 {
        let mut b = [0u8; 16];
        if t.proc.space.lock().read(tv, &mut b).is_err() {
            return -EFAULT;
        }
        let sec = i64::from_le_bytes(b[..8].try_into().unwrap());
        let usec = i64::from_le_bytes(b[8..].try_into().unwrap());
        if sec < 0 || usec < 0 {
            return -EINVAL;
        }
        limit = Some((sec as u64).saturating_mul(1_000_000).saturating_add(usec as u64));
    }
    let start = time::uptime_us();
    let r = select_fds(t, nfds, sets, limit).await;
    if let Some(us) = limit {
        let left = us.saturating_sub(time::uptime_us() - start);
        let mut b = [0u8; 16];
        b[..8].copy_from_slice(&(left / 1_000_000).to_le_bytes());
        b[8..].copy_from_slice(&(left % 1_000_000).to_le_bytes());
        // Как в Linux: адрес без права записи вызов не портит.
        let _ = t.proc.space.lock().write(tv, &b);
    }
    r
}

/// pselect6: срок — `struct timespec` (остаток пишется назад), маска
/// сигналов на время ожидания — `{ адрес, размер }` по адресу `sig`.
async fn pselect6(t: &mut Thread, nfds: i64, sets: [u64; 3], ts: u64, sig: u64) -> i64 {
    let limit = match optional_timespec(t, ts) {
        Ok(limit) => limit,
        Err(e) => return e,
    };
    if sig != 0 {
        let mut b = [0u8; 16];
        if t.proc.space.lock().read(sig, &mut b).is_err() {
            return -EFAULT;
        }
        let mask = u64::from_le_bytes(b[..8].try_into().unwrap());
        let size = u64::from_le_bytes(b[8..].try_into().unwrap());
        if let Err(e) = signal::wait_mask_arg(t, mask, size) {
            return e;
        }
    }
    let start = time::uptime_us();
    let r = select_fds(t, nfds, sets, limit).await;
    let r = signal::end_masked(t, r).await;
    if let Some(us) = limit {
        let left = us.saturating_sub(time::uptime_us() - start);
        let _ = write_timespec(t, ts, left);
    }
    r
}

const EPOLL_CTL_ADD: u64 = 1;
/// Куча ядра под подписку epoll (запись и доля роста вектора).
pub const INTEREST_HEAP: u64 = 192;
const _: () = assert!(size_of::<poll::Interest>() as u64 <= INTEREST_HEAP);
const ELOOP: i64 = 40;
const EPOLL_CTL_DEL: u64 = 2;
const EPOLL_CTL_MOD: u64 = 3;

/// struct epoll_event упакована: events u32, data u64 (12 байт).
fn epoll_ctl(t: &mut Thread, epfd: u64, op: u64, fd: u64, event: u64) -> i64 {
    // `int`: старшие биты регистра не значат ничего, а подписку ищут по числу.
    let fd = u64::from(fd as u32);
    let Some(ep_file) = files::get(t, epfd) else {
        return -files::EBADF;
    };
    let files::FileKind::Epoll(ep) = &ep_file.kind else {
        return -EINVAL;
    };
    let Some(target) = files::get(t, fd) else {
        return -files::EBADF;
    };
    if target.flags.load(core::sync::atomic::Ordering::Relaxed) & files::O_PATH != 0 {
        return -files::EBADF;
    }
    // Обычные файлы и каталоги всегда готовы: epoll их не принимает, и
    // библиотеки узнают по этому отказу, что файл читают потоки.
    if matches!(
        target.kind,
        files::FileKind::Mem(_)
            | files::FileKind::Data(_)
            | files::FileKind::Dir(_)
            | files::FileKind::Null
            | files::FileKind::Zero
            | files::FileKind::Sys(_)
            | files::FileKind::Stored(_)
            | files::FileKind::Draft(_)
            | files::FileKind::StoreDir(_)
            | files::FileKind::Db(_)
    ) {
        return -EPERM;
    }
    if Arc::ptr_eq(&ep_file, &target) {
        return -EINVAL;
    }
    let (events, data) = if op == EPOLL_CTL_DEL {
        (0, 0)
    } else {
        let mut b = [0u8; 12];
        if t.proc.space.lock().read(event, &mut b).is_err() {
            return -EFAULT;
        }
        (
            u32::from_le_bytes(b[..4].try_into().unwrap()),
            u64::from_le_bytes(b[4..].try_into().unwrap()),
        )
    };
    let mut list = ep.interests.lock();
    let pos = list
        .iter()
        .position(|i| i.fd == fd && Arc::ptr_eq(&i.file, &target));
    match (op, pos) {
        (EPOLL_CTL_ADD, Some(_)) => return -EEXIST,
        // Подписки в куче ядра: дескрипторов до MAX_FDS, epoll тоже до MAX_FDS.
        (EPOLL_CTL_ADD, None) => {
            let Some(heap) = t.proc.heap.charge(INTEREST_HEAP) else {
                return -ENOMEM;
            };
            if !crate::memory::try_grow(&mut list, 1) {
                return -ENOMEM;
            }
            let nested = match &target.kind {
                files::FileKind::Epoll(inner) => match t.proc.epoll_nesting.add(ep, inner) {
                    Ok(edge) => Some(edge),
                    Err(poll::NestError::Loop) => return -ELOOP,
                    Err(poll::NestError::Limit) => return -EINVAL,
                },
                _ => None,
            };
            list.push(poll::Interest {
                fd,
                file: target,
                events,
                data,
                reported: None,
                given: (0, 0),
                fired: false,
                quiet: None,
                waiting: None,
                watched: None,
                _nested: nested,
                _heap: heap,
            })
        }
        (EPOLL_CTL_MOD, Some(i)) => {
            list[i].events = events;
            list[i].data = data;
            list[i].fired = false;
            list[i].quiet = None;
            list[i].reported = None; // MOD снова взводит фронт
        }
        (EPOLL_CTL_DEL, Some(i)) => {
            list.remove(i);
        }
        (EPOLL_CTL_MOD | EPOLL_CTL_DEL, None) => return -2, // ENOENT
        _ => return -EINVAL,
    }
    drop(list);
    ep.waiters.wake_all();
    0
}

/// Ждёт событий: готовые сразу, иначе до изменения готовности или тайм-аута
/// (`None` — без тайм-аута, `Some(0)` — не ждать).
/// Готовые события epoll — не больше `max` (≤ 4096) записей `epoll_event`
/// по 12 байт — и номер сбора ([`poll::Epoll::undelivered`]); `None` — не
/// хватило памяти. Без ожидания и без памяти программы: годится и для других
/// ядер (`user::fast`).
pub(super) fn epoll_collect(ep: &poll::Epoll, max: u64) -> Option<(alloc::vec::Vec<u8>, u32)> {
    let mut out = crate::memory::try_with_capacity::<u8>(max as usize * 12)?;
    let mut list = ep.interests.lock();
    let number = ep.collect_number();
    let mut scanned = 0;
    let mut full = false;
    let mut pass = poll::Pass::default();
    for i in list.iter_mut() {
        // Событие — 12 байт. Сравнивать длину буфера с числом событий
        // нельзя: из `max` готовых дескрипторов наружу выходило около max/12.
        if (out.len() / 12) as u64 >= max {
            full = true;
            break;
        }
        scanned += 1;
        if i.fired {
            continue;
        }
        let r = if i.events & poll::EPOLLET != 0 {
            i.edge(&mut pass)
        } else {
            i.readiness(&mut pass)
        };
        if r != 0 {
            i.given = (number, (out.len() / 12) as u32);
            out.extend_from_slice(&r.to_le_bytes());
            out.extend_from_slice(&i.data.to_le_bytes());
            i.fired = i.events & poll::EPOLLONESHOT != 0;
        }
    }
    // Сообщено `max`: просмотренные — в конец, как в Linux, иначе
    // всегда готовые (EPOLLOUT простаивающих сокетов) в начале
    // списка заслоняли бы остальных навсегда.
    if full {
        list.rotate_left(scanned);
    }
    // Собранное отдаётся и при нехватке: эти события уже отмечены.
    (!out.is_empty() || !pass.short()).then_some((out, number))
}

/// Выдаёт программе собранные события. Массив доступен не весь — число
/// вошедших целиком, остальные достанутся следующему вызову.
fn epoll_deliver(t: &Thread, ep: &poll::Epoll, to: u64, out: &[u8], number: u32) -> i64 {
    let events = out.as_chunks::<12>().0;
    let mut space = t.proc.space.lock();
    if space.write(to, out).is_ok() {
        return events.len() as i64;
    }
    let mut done = 0;
    while events
        .get(done)
        .is_some_and(|e| space.write(to.wrapping_add(done as u64 * 12), e).is_ok())
    {
        done += 1;
    }
    drop(space);
    ep.undelivered(number, done as u32);
    if done > 0 { done as i64 } else { -EFAULT }
}

/// epoll_pwait и epoll_pwait2: ожидание с маской сигналов из памяти программы.
async fn epoll_pwait(
    t: &mut Thread,
    epfd: u64,
    events: u64,
    max: u64,
    timeout_us: Option<u64>,
    set: u64,
    size: u64,
) -> i64 {
    if let Err(e) = signal::wait_mask_arg(t, set, size) {
        return e;
    }
    let (proc, tid) = (t.proc.clone(), t.tid);
    proc.loop_enter(tid, epfd);
    let r = epoll_wait(t, epfd, events, max, timeout_us).await;
    proc.loop_leave(tid);
    signal::unwait_mask(t);
    r
}

async fn epoll_wait(
    t: &mut Thread,
    epfd: u64,
    events: u64,
    max: u64,
    timeout_us: Option<u64>,
) -> i64 {
    let Some(ep_file) = files::get(t, epfd) else {
        return -files::EBADF;
    };
    if !matches!(ep_file.kind, files::FileKind::Epoll(_)) || max == 0 || max > 4096 {
        return -EINVAL;
    }
    let mut change = poll::Change::default();
    let started = t.deadline;
    let deadline =
        timeout_us.map(|us| started.unwrap_or_else(|| time::uptime_us().saturating_add(us)));
    loop {
        let files::FileKind::Epoll(ep) = &ep_file.kind else {
            unreachable!()
        };
        let Some((out, number)) = epoll_collect(ep, max) else {
            return -ENOMEM;
        };
        if !out.is_empty() {
            return epoll_deliver(t, ep, events, &out, number);
        }
        if deadline.is_some_and(|d| time::uptime_us() >= d) || t.proc.exiting() {
            return 0;
        }
        let wait = change.wait(core::slice::from_ref(&ep_file));
        let all = match deadline {
            None => wait.await,
            Some(d) => match select(wait, sleep_until(d)).await {
                Either::First(all) => all,
                Either::Second(()) => return 0,
            },
        };
        if !all {
            return -ENOMEM;
        }
    }
}


/// `getrusage`: время процессора и пик памяти процесса (`RUSAGE_SELF`) или
/// потока (`RUSAGE_THREAD`, пик — процесса, как у Linux), у детей
/// (`RUSAGE_CHILDREN`) — нули: `fork` нет. Время — весь учёт `run_thread`
/// (кольцо 3 и работа ядра по просьбе программы) в `ru_utime`; раздельно
/// ядро не считает, `ru_stime` — 0. Остальные поля — 0.
/// `who` — `int` Linux: старшие 32 бита регистра не смотрятся.
fn getrusage(t: &mut Thread, who: i32, addr: u64) -> i64 {
    const RUSAGE_SELF: i32 = 0;
    const RUSAGE_CHILDREN: i32 = -1;
    const RUSAGE_THREAD: i32 = 1;
    let (cpu_us, peak_kib) = match who {
        RUSAGE_SELF => (
            t.proc.cpu_us.load(core::sync::atomic::Ordering::Relaxed),
            t.proc.space.lock().pages_peak() * 4,
        ),
        RUSAGE_THREAD => (t.cpu_us, t.proc.space.lock().pages_peak() * 4),
        RUSAGE_CHILDREN => (0, 0),
        _ => return -EINVAL,
    };
    // struct rusage: ru_utime, ru_stime (timeval по 16 байт), 14 long.
    let mut b = [0u8; 144];
    b[0..8].copy_from_slice(&(cpu_us / 1_000_000).to_le_bytes());
    b[8..16].copy_from_slice(&(cpu_us % 1_000_000).to_le_bytes());
    b[32..40].copy_from_slice(&peak_kib.to_le_bytes());
    if t.proc.space.lock().write(addr, &b).is_err() {
        return -EFAULT;
    }
    0
}

/// struct utsname: 6 полей по 65 байт.
fn uname(t: &mut Thread, buf: u64) -> i64 {
    let mut b = [0u8; 65 * 6];
    let fields: [&[u8]; 6] = [
        b"Linux",
        b"wsos",
        b"6.8.0-wsos",
        b"#1 SMP WS-OS",
        b"x86_64",
        b"(none)",
    ];
    for (i, f) in fields.iter().enumerate() {
        b[i * 65..i * 65 + f.len()].copy_from_slice(f);
    }
    if t.proc.space.lock().write(buf, &b).is_ok() {
        0
    } else {
        -EFAULT
    }
}

/// struct sysinfo (112 байт): время работы, память, число процессов.
fn sysinfo(t: &mut Thread, buf: u64) -> i64 {
    let mut b = [0u8; 112];
    let uptime = time::uptime_us() / 1_000_000;
    let (total, free) = t.proc.memory();
    b[0..8].copy_from_slice(&uptime.to_le_bytes());
    b[32..40].copy_from_slice(&total.to_le_bytes()); // totalram
    b[40..48].copy_from_slice(&free.to_le_bytes()); // freeram
    b[80..82].copy_from_slice(&1u16.to_le_bytes()); // procs
    b[104..108].copy_from_slice(&1u32.to_le_bytes()); // mem_unit
    if t.proc.space.lock().write(buf, &b).is_ok() {
        0
    } else {
        -EFAULT
    }
}

/// Все ядра, на которых идут программы (`smp`): по маске Bun, JavaScriptCore
/// и рантайм Go выбирают число потоков. Возвращает размер маски.
fn sched_getaffinity(t: &mut Thread, size: u64, mask: u64) -> i64 {
    if size < 8 {
        return -EINVAL;
    }
    if t.proc.space.lock().write(mask, &all_cpus().to_le_bytes()).is_ok() {
        8
    } else {
        -EFAULT
    }
}

/// Маска всех ядер, на которых идут программы.
fn all_cpus() -> u64 {
    let n = crate::smp::count().min(64);
    if n == 64 { u64::MAX } else { (1u64 << n) - 1 }
}

/// Поток может идти на любом ядре, и просьба об этом же ничего не меняет:
/// CoreCLR возвращает так каждому новому потоку маску процесса и на отказе
/// завершается. Закрепления за частью ядер нет.
fn sched_setaffinity(t: &mut Thread, size: u64, mask: u64) -> i64 {
    let mut asked = [0u8; 8];
    let n = size.min(8) as usize;
    if t.proc.space.lock().read(mask, &mut asked[..n]).is_err() {
        return -EFAULT;
    }
    let (asked, all) = (u64::from_le_bytes(asked), all_cpus());
    if asked & all == all {
        0
    } else if asked & all == 0 {
        -EINVAL
    } else {
        -ENOSYS
    }
}

/// Номер ядра, на котором идёт поток, и узел NUMA (всегда 0). На Linux
/// это vDSO, у WS-OS — вызов: `sched_getcpu` musl без vDSO зовёт ядро,
/// .NET так раскладывает кэши пулов по ядрам. Третий аргумент (кэш) Linux
/// не читает с 2.6.24.
fn getcpu(t: &mut Thread, cpu: u64, node: u64) -> i64 {
    let mut space = t.proc.space.lock();
    let index = super::trap::cpu_index() as u32;
    for (ptr, value) in [(cpu, index), (node, 0u32)] {
        if ptr != 0 && space.write(ptr, &value.to_le_bytes()).is_err() {
            return -EFAULT;
        }
    }
    0
}

/// Лимиты: стек 8 МиБ, дескрипторов MAX_FDS, остальное без ограничений.
fn prlimit(t: &mut Thread, resource: u64, new: u64, old: u64) -> i64 {
    const RLIMIT_STACK: u64 = 3;
    const RLIMIT_NOFILE: u64 = 7;
    const RLIM_NLIMITS: u32 = 16;
    if resource as u32 >= RLIM_NLIMITS {
        return -EINVAL;
    }
    let _ = new;
    if old == 0 {
        return 0;
    }
    let (cur, max) = match resource {
        RLIMIT_STACK => (8u64 << 20, u64::MAX),
        RLIMIT_NOFILE => {
            let n = t.proc.files.lock().limit as u64;
            (n, n)
        }
        _ => (u64::MAX, u64::MAX),
    };
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&cur.to_le_bytes());
    b[8..].copy_from_slice(&max.to_le_bytes());
    if t.proc.space.lock().write(old, &b).is_ok() {
        0
    } else {
        -EFAULT
    }
}

/// prctl: имя потока (PR_SET_NAME) и имена областей (PR_SET_VMA) принимаются
/// без действия; остальное — EINVAL.
fn prctl(t: &mut Thread, option: u64, arg: u64) -> i64 {
    const PR_SET_NAME: u64 = 15;
    const PR_GET_NAME: u64 = 16;
    const PR_SET_VMA: u64 = 0x5356_4d41;
    match option {
        PR_SET_VMA => 0,
        // Имя потока: 15 байт и ноль, длиннее — обрезается.
        PR_SET_NAME => {
            let mut name = [0u8; 16];
            for (i, byte) in name[..15].iter_mut().enumerate() {
                let mut b = [0u8; 1];
                if t.proc.space.lock().read(arg + i as u64, &mut b).is_err() {
                    return -EFAULT;
                }
                if b[0] == 0 {
                    break;
                }
                *byte = b[0];
            }
            t.comm = name;
            0
        }
        PR_GET_NAME if t.proc.space.lock().write(arg, &t.comm).is_err() => -EFAULT,
        PR_GET_NAME => 0,
        _ => -EINVAL,
    }
}

fn getrandom(t: &mut Thread, buf: u64, len: u64, flags: u64) -> i64 {
    // Буфер по запросу программы — вне запаса кучи ядра, без паники
    // (аудит 2026-12-16, H7).
    // GRND_NONBLOCK, GRND_RANDOM, GRND_INSECURE; два последних — не вместе.
    if flags as u32 & !7 != 0 || flags & 6 == 6 {
        return -EINVAL;
    }
    let Some(mut data) = crate::memory::try_zeroed((len as usize).min(1 << 16)) else {
        return -ENOMEM;
    };
    if crate::rng::fill(&mut data).is_err() {
        return -EAGAIN;
    }
    if t.proc.space.lock().write(buf, &data).is_ok() {
        data.len() as i64
    } else {
        -EFAULT
    }
}

// --- Потоки ---------------------------------------------------------------

const CLONE_VM: u64 = 0x100;
const CLONE_FS: u64 = 0x200;
const CLONE_FILES: u64 = 0x400;
const CLONE_SIGHAND: u64 = 0x800;
const CLONE_THREAD: u64 = 0x1_0000;
const CLONE_SETTLS: u64 = 0x8_0000;
const CLONE_PARENT_SETTID: u64 = 0x10_0000;
const CLONE_CHILD_CLEARTID: u64 = 0x20_0000;
const CLONE_CHILD_SETTID: u64 = 0x100_0000;

/// clone(flags, newsp, parent_tid, child_tid, tls) — только потоки.
fn clone(t: &mut Thread, flags: u64, stack: u64, parent_tid: u64, child_tid: u64, tls: u64) -> i64 {
    match new_thread(t, flags, stack, parent_tid, child_tid, tls) {
        // `clone3` остаётся с ENOSYS: по нему glibc переходит на `clone`.
        ret if ret == -ENOSYS => -EACCES,
        ret => ret,
    }
}

/// clone3(struct clone_args *, size): flags, pidfd, child_tid, parent_tid,
/// exit_signal, stack, stack_size, tls (по 8 байт).
fn clone3(t: &mut Thread, args: u64, size: u64) -> i64 {
    if size < 64 {
        return -EINVAL;
    }
    let mut b = [0u8; 64];
    if t.proc.space.lock().read(args, &mut b).is_err() {
        return -EFAULT;
    }
    let f = |i: usize| u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
    let (flags, child_tid, parent_tid, stack, stack_size, tls) =
        (f(0), f(2), f(3), f(5), f(6), f(7));
    let Some(top) = stack.checked_add(stack_size) else {
        return -EINVAL;
    };
    new_thread(t, flags, top, parent_tid, child_tid, tls)
}

/// Ответ на вызов вне профиля. Новый процесс — запрет, а не «вызова нет»:
/// Node (libuv) отдаёт EACCES обработчику ошибки, а ENOSYS бросает из самого
/// вызова, и программа, которая только искала `git`, останавливалась на полпути.
pub fn refusal(nr: u64) -> i64 {
    const NEW_PROCESS: [u64; 4] = [57, 58, 59, 322]; // fork, vfork, execve, execveat
    if NEW_PROCESS.contains(&nr) {
        -EACCES
    } else {
        -ENOSYS
    }
}

/// Вызов заводит поток.
pub fn is_clone(nr: u64) -> bool {
    matches!(nr, SYS_CLONE | SYS_CLONE3)
}

fn new_thread(
    t: &mut Thread,
    flags: u64,
    stack: u64,
    parent_tid: u64,
    child_tid: u64,
    tls: u64,
) -> i64 {
    if flags & (CLONE_VM | CLONE_THREAD) != CLONE_VM | CLONE_THREAD {
        // Профиль, который тихо отказывает в fork (python: os.fork,
        // multiprocessing), не пишет и этот отказ в лог.
        const SYS_FORK: u64 = 57;
        if t.proc.policy.profile.is_quiet(SYS_FORK) {
            crate::metrics::USER_SYSCALL_QUIET.inc();
            return -ENOSYS;
        }
        if call_denied(t) {
            log!(
                "user",
                "{}[{}]: clone without CLONE_VM|CLONE_THREAD (fork) is not supported",
                t.proc.name,
                t.proc.pid
            );
        }
        return -ENOSYS;
    }
    // Память, дескрипторы, каталог и обработчики сигналов у потоков процесса
    // общие: поток со своими ядро не заводит, и обещать это нельзя.
    if flags & (CLONE_FS | CLONE_FILES | CLONE_SIGHAND) != CLONE_FS | CLONE_FILES | CLONE_SIGHAND {
        return -EINVAL;
    }
    // Поток — задача исполнителя, состояние FPU и сигналов в куче ядра.
    let (threads, most) = t.proc.thread_limit();
    if threads >= most {
        return -EAGAIN;
    }
    let Some(heap) = t.proc.heap.charge(super::THREAD_HEAP) else {
        return -EAGAIN;
    };
    // TLS идёт в MSR FS_BASE: неканонический адрес дал бы #GP в ядре (как
    // проверяет arch_prctl).
    let tls = if flags & CLONE_SETTLS != 0 {
        match UserAddr::new(tls) {
            Some(a) => Some(a),
            None => return -EINVAL,
        }
    } else {
        None
    };
    // Стек потока — в нижней половине, как TLS (аудит 9 декабря 2026, А1):
    // неканонический RSP ядро не отдаёт в `iretq`, а стек вне памяти
    // программы ей всё равно не годится.
    if stack != 0 && UserAddr::new(stack).is_none() {
        return -EINVAL;
    }
    let mut ctx = t.ctx;
    ctx.gprs.rax = 0;
    if stack != 0 {
        ctx.rsp = stack;
    }
    if let Some(tls) = tls {
        ctx.fs_base = tls.get();
    }
    let clear = if flags & CLONE_CHILD_CLEARTID != 0 {
        child_tid
    } else {
        0
    };
    let Some(thread) = super::prepare_thread(t, ctx, clear, heap) else {
        return -EAGAIN;
    };
    // Адреса номера потока — проверены до его запуска: после запуска
    // `EFAULT` оставил бы работать поток, о котором программа не знает
    // (аудит 2026-12-16, M11). Сначала оба, потом запись: при отказе память
    // программы прежняя.
    let settid = |want: bool, at: u64| want.then_some(at);
    let targets = [
        settid(flags & CLONE_PARENT_SETTID != 0, parent_tid),
        settid(flags & CLONE_CHILD_SETTID != 0, child_tid),
    ];
    {
        let mut space = t.proc.space.lock();
        let mut each = targets.iter().flatten();
        if each.any(|&at| space.check_write(at, 4).is_err()) {
            return -EFAULT;
        }
        // Под той же блокировкой: отображения между ними не меняются.
        for &at in targets.iter().flatten() {
            let _ = space.write(at, &thread.tid.to_le_bytes());
        }
    }
    let tid = thread.tid;
    super::start_thread(thread);
    i64::from(tid)
}

const FUTEX_WAIT: u32 = 0;
const FUTEX_WAKE: u32 = 1;
const FUTEX_REQUEUE: u32 = 3;
const FUTEX_CMP_REQUEUE: u32 = 4;
const FUTEX_WAIT_BITSET: u32 = 9;
const FUTEX_WAKE_BITSET: u32 = 10;
const FUTEX_PRIVATE_FLAG: u32 = 128;
const FUTEX_CLOCK_REALTIME: u32 = 256;

/// `timeout` у REQUEUE — число переносимых (val2), `addr2` — куда, `bitset`
/// у CMP_REQUEUE — ожидаемое значение (val3).
async fn futex_call(
    t: &mut Thread,
    addr: u64,
    op: u32,
    val: u32,
    timeout: u64,
    addr2: u64,
    bitset: u32,
) -> i64 {
    let cmd = op & !(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME);
    let pid = t.proc.pid;
    match cmd {
        FUTEX_WAIT | FUTEX_WAIT_BITSET => {
            let bitset = if cmd == FUTEX_WAIT { u32::MAX } else { bitset };
            if bitset == 0 {
                return -EINVAL;
            }
            // Срок: FUTEX_WAIT — относительный, FUTEX_WAIT_BITSET — абсолютный
            // (CLOCK_MONOTONIC или, с флагом, CLOCK_REALTIME).
            let deadline = if timeout == 0 {
                None
            } else {
                let us = match read_timespec(t, timeout) {
                    Ok(us) => us,
                    Err(e) => return e,
                };
                Some(if cmd == FUTEX_WAIT {
                    let started = t.deadline;
                    Deadline::Uptime(
                        started.unwrap_or_else(|| time::uptime_us().saturating_add(us)),
                    )
                } else if op & FUTEX_CLOCK_REALTIME != 0 {
                    Deadline::Wall(us)
                } else {
                    Deadline::Uptime(us)
                })
            };
            let mut word = [0u8; 4];
            if t.proc.space.lock().read(addr, &mut word).is_err() {
                return -EFAULT;
            }
            if u32::from_le_bytes(word) != val {
                return -EAGAIN;
            }
            let wait = futex::enqueue(pid, addr, bitset);
            // FUTEX_WAKE идёт и на других ядрах (`fast`), мимо CPU 0: между
            // проверкой выше и постановкой в таблицу пробуждение могло пройти.
            // Повторная проверка после постановки: сменивший слово и будящий
            // либо увидит запись, либо мы увидим новое значение.
            let mut again = [0u8; 4];
            if t.proc.space.lock().read(addr, &mut again).is_err()
                || u32::from_le_bytes(again) != val
            {
                return if wait.finish() { 0 } else { -EAGAIN };
            }
            let t0 = time::uptime_us();
            match deadline {
                None => wait.sleep().await,
                Some(deadline) => {
                    select(wait.sleep(), deadline.wait()).await;
                }
            }
            // Без срока сон кончается только пробуждением.
            let r = if wait.finish() { 0 } else { -ETIMEDOUT };
            crate::metrics::FUTEX_SLEEPS.inc();
            crate::metrics::FUTEX_SLEEP_US.add(time::uptime_us() - t0);
            r
        }
        FUTEX_WAKE => i64::from(futex::wake(pid, addr, val, u32::MAX)),
        // musl: pthread_cond_* передаёт ожидание мьютексу через REQUEUE и
        // обычного пробуждения взамен не делает (без него поток спит вечно).
        FUTEX_REQUEUE | FUTEX_CMP_REQUEUE => {
            if (val as i32) < 0 || (timeout as i32) < 0 {
                return -EINVAL;
            }
            if cmd == FUTEX_CMP_REQUEUE {
                let mut word = [0u8; 4];
                if t.proc.space.lock().read(addr, &mut word).is_err() {
                    return -EFAULT;
                }
                if u32::from_le_bytes(word) != bitset {
                    return -EAGAIN;
                }
            }
            let (woken, moved) = futex::requeue(
                pid,
                addr,
                val,
                timeout.min(u64::from(u32::MAX)) as u32,
                addr2,
            );
            i64::from(woken)
                + if cmd == FUTEX_CMP_REQUEUE {
                    i64::from(moved)
                } else {
                    0
                }
        }
        FUTEX_WAKE_BITSET => i64::from(futex::wake(pid, addr, val, bitset)),
        // Часы по выбору — только у LOCK_PI2 (как в Linux).
        pi::LOCK | pi::UNLOCK | pi::TRYLOCK if op & FUTEX_CLOCK_REALTIME != 0 => -ENOSYS,
        pi::LOCK | pi::LOCK2 | pi::TRYLOCK => pi_lock(t, addr, op, timeout).await,
        pi::UNLOCK => pi_unlock(t, addr).await,
        _ => {
            if call_denied(t) {
                log!(
                    "user",
                    "{}[{}]: unsupported futex op {op:#x}",
                    t.proc.name,
                    pid
                );
            }
            -ENOSYS
        }
    }
}

impl pi::Memory for super::vm::AddressSpace {
    fn word(&mut self, addr: u64) -> Option<u32> {
        let mut b = [0u8; 4];
        self.read(addr, &mut b).ok()?;
        Some(u32::from_le_bytes(b))
    }

    fn long(&mut self, addr: u64) -> Option<u64> {
        let mut b = [0u8; 8];
        self.read(addr, &mut b).ok()?;
        Some(u64::from_le_bytes(b))
    }

    fn swap(&mut self, addr: u64, old: u32, new: u32) -> Option<bool> {
        self.swap_word(addr, old, new).ok()
    }
}

/// Захват мьютекса PI. Срок — всегда абсолютный: у LOCK_PI по настенным
/// часам, у LOCK_PI2 по монотонным, если не просили иначе.
async fn pi_lock(t: &mut Thread, addr: u64, op: u32, timeout: u64) -> i64 {
    let cmd = op & !(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME);
    if !addr.is_multiple_of(4) {
        return -EINVAL;
    }
    let deadline = match timeout {
        0 => None,
        _ if cmd == pi::TRYLOCK => None,
        ts => match read_timespec(t, ts) {
            Ok(us) if cmd == pi::LOCK2 && op & FUTEX_CLOCK_REALTIME == 0 => {
                Some(Deadline::Uptime(us))
            }
            Ok(us) => Some(Deadline::Wall(us)),
            Err(e) => return e,
        },
    };
    // Попытка не ждёт, и в Linux сигнал её не прерывает: EINTR программа не ждёт.
    t.sig.shield(cmd == pi::TRYLOCK);
    let (proc, tid) = (t.proc.clone(), t.tid);
    let wait = loop {
        let queued = pi::next(proc.pid, addr).is_some();
        let step = pi::acquire(
            &mut *proc.space.lock(),
            addr,
            tid,
            queued,
            cmd != pi::TRYLOCK,
            |owner| proc.threads.lock().iter().any(|th| th.tid == owner),
        );
        match step {
            pi::Step::Done => return 0,
            // Без `await` после отметки в слове: владелец, который её увидел,
            // отпускает на этом же ядре и застанет запись.
            pi::Step::Wait => break pi::enqueue(proc.pid, addr, tid),
            // Слово сменила программа; если она меняет его без конца, ядро
            // между попытками свободно.
            pi::Step::Again => super::yield_now().await,
            pi::Step::Fault => return -EFAULT,
            pi::Step::Deadlock => return -EDEADLK,
            pi::Step::NoOwner => return -ESRCH,
            pi::Step::Busy => return -EAGAIN,
            pi::Step::NotOwner => return -EPERM,
        }
    };
    let t0 = time::uptime_us();
    match deadline {
        None => wait.sleep().await,
        Some(deadline) => {
            select(wait.sleep(), deadline.wait()).await;
        }
    }
    crate::metrics::FUTEX_SLEEPS.inc();
    crate::metrics::FUTEX_SLEEP_US.add(time::uptime_us() - t0);
    if wait.owns() { 0 } else { -ETIMEDOUT }
}

async fn pi_unlock(t: &mut Thread, addr: u64) -> i64 {
    if !addr.is_multiple_of(4) {
        return -EINVAL;
    }
    // Как в Linux, сигнал не прерывает: glibc после EINTR не повторяет, и
    // мьютекс остался бы за этим потоком навсегда.
    t.sig.shield(true);
    let (pid, tid) = (t.proc.pid, t.tid);
    loop {
        let next = pi::next(pid, addr);
        let step = pi::release(&mut *t.proc.space.lock(), addr, tid, next, false);
        match step {
            pi::Step::Done => {
                pi::grant(pid, addr);
                return 0;
            }
            pi::Step::Again => super::yield_now().await,
            pi::Step::Fault => return -EFAULT,
            _ => return -EPERM,
        }
    }
}

/// Пора ли сказать в логе о вызове без поддержки (`denials.rs`). Без этого
/// лог ядра засыпается одним вызовом в цикле (найдено
/// `tools/test-sysfuzz-glibc.sh`).
fn call_denied(t: &Thread) -> bool {
    super::denials::count(&t.proc.policy.name, super::denials::Kind::Call, None)
}

// --- Время ----------------------------------------------------------------

const CLOCK_REALTIME: u64 = 0;
const CLOCK_MONOTONIC: u64 = 1;
const CLOCK_PROCESS_CPUTIME_ID: u64 = 2;
const CLOCK_THREAD_CPUTIME_ID: u64 = 3;
const CLOCK_MONOTONIC_RAW: u64 = 4;
const CLOCK_REALTIME_COARSE: u64 = 5;
const CLOCK_MONOTONIC_COARSE: u64 = 6;
const CLOCK_BOOTTIME: u64 = 7;

/// Значение часов в микросекундах. Время процессора — учёт `run_thread`:
/// кольцо 3 и работа ядра в вызовах и страницах по обращению; ожидание
/// (сон, `epoll_wait`, `futex`) в него не входит.
fn clock_us(t: &Thread, clock: u64) -> Option<u64> {
    match clock {
        CLOCK_THREAD_CPUTIME_ID => Some(t.cpu_us),
        CLOCK_PROCESS_CPUTIME_ID => Some(t.proc.cpu_us.load(core::sync::atomic::Ordering::Relaxed)),
        _ => match own_cpu_clock(t, clock as i32) {
            Some(own) => clock_us(t, own),
            None => shared_clock_us(clock),
        },
    }
}

/// Часы процессорного времени с номером процесса или потока внутри
/// (`clock_getcpuclockid`, `pthread_getcpuclockid`): `!номер << 3`, бит 2 —
/// поток, младшие два — вид счёта. Без них завершается рантайм Haskell.
/// Только свои: процесса и вызвавшего потока.
fn own_cpu_clock(t: &Thread, clock: i32) -> Option<u64> {
    if clock >= 0 || clock & 3 == 3 {
        return None;
    }
    let of = !(clock >> 3) as u32;
    if clock & 4 != 0 {
        (of == 0 || of == t.tid).then_some(CLOCK_THREAD_CPUTIME_ID)
    } else {
        (of == 0 || of == t.proc.pid).then_some(CLOCK_PROCESS_CPUTIME_ID)
    }
}

/// Часы, общие для всех потоков: годятся и для других ядер (`user::fast`).
pub(super) fn shared_clock_us(clock: u64) -> Option<u64> {
    match clock {
        CLOCK_REALTIME | CLOCK_REALTIME_COARSE => Some(clock::now_unix_us()),
        CLOCK_MONOTONIC | CLOCK_MONOTONIC_RAW | CLOCK_MONOTONIC_COARSE | CLOCK_BOOTTIME => {
            Some(time::uptime_us())
        }
        _ => None,
    }
}

/// struct timespec { tv_sec, tv_nsec } в микросекундах.
pub(super) fn read_timespec(t: &Thread, addr: u64) -> Result<u64, i64> {
    let mut b = [0u8; 16];
    if t.proc.space.lock().read(addr, &mut b).is_err() {
        return Err(-EFAULT);
    }
    let sec = i64::from_le_bytes(b[..8].try_into().unwrap());
    let nsec = i64::from_le_bytes(b[8..].try_into().unwrap());
    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
        return Err(-EINVAL);
    }
    // Больше ~584 тысяч лет в микросекундах не помещается: такой срок — «никогда».
    Ok(
        (sec as u64)
            .saturating_mul(1_000_000)
            .saturating_add(nsec as u64 / 1000),
    )
}

pub(super) fn write_timespec(t: &Thread, addr: u64, us: u64) -> i64 {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&(us / 1_000_000).to_le_bytes());
    b[8..].copy_from_slice(&((us % 1_000_000) * 1000).to_le_bytes());
    if t.proc.space.lock().write(addr, &b).is_ok() {
        0
    } else {
        -EFAULT
    }
}

const TIMER_ABSTIME: u64 = 1;

/// Срок ожидания по одним из часов.
enum Deadline {
    /// CLOCK_MONOTONIC, мкс.
    Uptime(u64),
    /// CLOCK_REALTIME, мкс Unix.
    Wall(u64),
}

impl Deadline {
    /// Настенные часы подводятся плавно (до 0,5% хода) и шагом, поэтому срок по
    /// ним сверяется после сна: иначе при спешащих часах ожидание в 100 мс
    /// кончалось на 0,5 мс раньше срока (LTP futex_wait_bitset01). Раз в минуту
    /// — чтобы шаг вперёд не оставил спать лишнее.
    async fn wait(self) {
        const RECHECK_US: u64 = 60_000_000;
        match self {
            Deadline::Uptime(at) => sleep_until(at).await,
            Deadline::Wall(at) => loop {
                let left = at.saturating_sub(clock::now_unix_us());
                if left == 0 {
                    return;
                }
                sleep_until(time::uptime_us().saturating_add(left.min(RECHECK_US))).await;
            },
        }
    }
}

async fn clock_nanosleep(t: &mut Thread, clock: u64, flags: u64, req: u64, rem: u64) -> i64 {
    // Сон по часам процессора (как в Linux для потока — EINVAL): ожидание
    // до заданного времени работы не поддерживается.
    if clock == CLOCK_THREAD_CPUTIME_ID || clock == CLOCK_PROCESS_CPUTIME_ID {
        return -EINVAL;
    }
    let Some(now) = clock_us(t, clock) else {
        return -EINVAL;
    };
    if matches!(
        clock,
        CLOCK_MONOTONIC_RAW | CLOCK_REALTIME_COARSE | CLOCK_MONOTONIC_COARSE
    ) {
        return -files::EOPNOTSUPP;
    }
    let us = match read_timespec(t, req) {
        Ok(us) => us,
        Err(e) => return e,
    };
    let absolute = flags & TIMER_ABSTIME != 0;
    if absolute && clock == CLOCK_REALTIME {
        Deadline::Wall(us).wait().await;
        return 0;
    }
    if absolute {
        sleep_until(time::uptime_us().saturating_add(us.saturating_sub(now))).await;
    } else {
        sleep_for(t, us, rem).await;
    }
    0
}

/// Сон на `us`. Прерванный сигналом (`EINTR`) пишет остаток в `rem`, если он
/// не 0: программы досыпают его в цикле, и без записи спали бы сначала.
async fn sleep_for(t: &Thread, us: u64, rem: u64) {
    /// Сигнал бросает ожидание вызова: остаток пишется при этом.
    struct Rest<'a> {
        t: &'a Thread,
        until: u64,
        rem: u64,
    }
    impl Drop for Rest<'_> {
        fn drop(&mut self) {
            if self.rem != 0 {
                let left = self.until.saturating_sub(time::uptime_us());
                write_timespec(self.t, self.rem, left);
            }
        }
    }
    // Сон мог начаться на другом ядре ([`super::fast`]).
    let until = t
        .deadline
        .unwrap_or_else(|| time::uptime_us().saturating_add(us));
    let mut rest = Rest { t, until, rem };
    sleep_until(until).await;
    rest.rem = 0;
}

const MAP_SHARED: u64 = 0x01;
const MAP_PRIVATE: u64 = 0x02;
const MAP_FIXED: u64 = 0x10;
/// Ниже программа ничего не отображает (`/proc/sys/vm/mmap_min_addr`).
const MIN_ADDR: u64 = 65536;
const MAP_ANONYMOUS: u64 = 0x20;
const MAP_FIXED_NOREPLACE: u64 = 0x10_0000;
/// Адрес ниже 2 ГиБ: код JIT с 32-битными ссылками.
const MAP_32BIT: u64 = 0x40;
const MAP_NORESERVE: u64 = 0x4000;
/// Тип отображения — младшие четыре бита флагов.
const MAP_TYPE: u64 = 0x0f;
/// MAP_SHARED со строгой проверкой флагов: неизвестный флаг — EOPNOTSUPP,
/// а не молчаливый пропуск, как у MAP_SHARED.
const MAP_SHARED_VALIDATE: u64 = 0x03;
/// Флаги, которые MAP_SHARED_VALIDATE принимает у любого файла
/// (`LEGACY_MAP_MASK` в Linux): MAP_SHARED, MAP_PRIVATE, MAP_FIXED,
/// MAP_ANONYMOUS, MAP_32BIT, MAP_GROWSDOWN, MAP_DENYWRITE, MAP_EXECUTABLE,
/// MAP_LOCKED, MAP_NORESERVE, MAP_POPULATE, MAP_NONBLOCK, MAP_STACK,
/// MAP_HUGETLB, MAP_UNINITIALIZED, MAP_HUGE_2MB и MAP_HUGE_1GB. Чего здесь нет,
/// — MAP_SYNC (0x80000): он означает постоянную память (DAX) и обещает, что
/// запись через отображение долговечна без fsync. DAX у WS-OS нет, и Linux
/// на обычном файле отвечает EOPNOTSUPP; принятый молча, MAP_SYNC убеждал
/// InnoDB, что redo-журнал не нужно fsync-ать (замер MariaDB).
const MAP_VALIDATE_KNOWN: u64 = 0x01
    | 0x02
    | 0x10
    | 0x20
    | 0x40
    | 0x100
    | 0x800
    | 0x1000
    | 0x2000
    | 0x4000
    | 0x8000
    | 0x1_0000
    | 0x2_0000
    | 0x4_0000
    | 0x400_0000
    | (21 << 26)
    | (30 << 26);
const MADV_DONTNEED: u64 = 4;
const MADV_FREE: u64 = 8;
const PAGE: u64 = crate::memory::PAGE_SIZE;

fn vm_err(e: VmError) -> i64 {
    match e {
        VmError::NoMemory | VmError::NoSpace => -ENOMEM,
        VmError::Fault => -EFAULT,
        VmError::Access => -EACCES,
    }
}

/// `PROT_EXEC` у программы, чей профиль не даёт создавать исполняемую память
/// (код статической программы отображает загрузчик ядра, а не она сама).
fn exec_denied(t: &Thread, prot: u64) -> bool {
    const PROT_EXEC: u64 = 4;
    prot & PROT_EXEC != 0 && !t.proc.policy.profile.exec
}

/// [`exec_denied`], о котором программа Python говорит непонятно: причина и
/// ключ манифеста — в логе.
fn exec_refused(t: &Thread) -> i64 {
    let policy = &t.proc.policy;
    if policy.profile.name == "python" && super::denials::count(&policy.name, super::denials::Kind::Exec, None) {
        log!(
            "user",
            "{}[{}]: executable memory only from files of the release: EACCES (jit = true allows it)",
            t.proc.name,
            t.proc.pid
        );
    }
    -EACCES
}

/// `noexec` программы: записанный файл `path` не исполняется. Отказ — в лог и
/// журнал.
fn noexec_denied(t: &Thread, prot: u64, path: Option<&str>) -> bool {
    const PROT_EXEC: u64 = 4;
    if prot & PROT_EXEC == 0 || !crate::rules::noexec(&t.proc.policy) {
        return false;
    }
    if super::denials::count(&t.proc.policy.name, super::denials::Kind::Exec, None) {
        let what = path.unwrap_or("a mapped file");
        crate::audit::record(
            "exec-denied",
            &alloc::format!("{} {what}", t.proc.name),
        );
        log_quoting!(
            "user",
            "{}[{}]: {what} cannot run as code (noexec): EACCES",
            t.proc.name,
            t.proc.pid
        );
    }
    true
}

/// Анонимная память и отображения файлов. MAP_SHARED файла в памяти
/// отображает его кадры (запись видна в файле); у файлов архива и
/// анонимной памяти одного процесса MAP_SHARED — как MAP_PRIVATE.
async fn mmap(t: &mut Thread, addr: u64, len: u64, prot: u64, flags: u64, fd: i64, off: u64) -> i64 {
    if flags & MAP_ANONYMOUS == 0 && files::get(t, fd as u64).is_none() {
        return -files::EBADF;
    }
    if len == 0 || !addr.is_multiple_of(PAGE) {
        return -EINVAL;
    }
    // Тип — как в Linux: MAP_SHARED и MAP_PRIVATE; MAP_SHARED_VALIDATE —
    // только у файла и только с известными флагами; прочее — EINVAL.
    match flags & MAP_TYPE {
        MAP_SHARED | MAP_PRIVATE => {}
        MAP_SHARED_VALIDATE if flags & MAP_ANONYMOUS == 0 => {
            if flags & !MAP_VALIDATE_KNOWN != 0 {
                return -files::EOPNOTSUPP;
            }
        }
        _ => return -EINVAL,
    }
    // Профилю с `exec_files` код дают только файлы выпуска: проверка — ниже,
    // когда известен источник.
    let from_release = t.proc.policy.profile.exec_files && flags & MAP_ANONYMOUS == 0;
    if exec_denied(t, prot) && !from_release {
        return exec_refused(t);
    }
    let Some(len) = round_up(len) else {
        return -ENOMEM;
    };
    let fixed = flags & (MAP_FIXED | MAP_FIXED_NOREPLACE) != 0;
    // MAP_FIXED вне нижней половины — EINVAL; подсказка там просто не годится.
    let hint = Pages::new(addr, len);
    if fixed && hint.is_none() {
        return -EINVAL;
    }
    // Как `vm.mmap_min_addr` в Linux: нулевой указатель ни на что не показывает.
    if fixed && addr < MIN_ADDR {
        return -EPERM;
    }
    // Путь файла — для отчёта о падении (`AddressSpace::note_image`).
    let mut image = None;
    let (file, secret) = if flags & MAP_ANONYMOUS == 0 {
        if !off.is_multiple_of(PAGE) {
            return -EINVAL;
        }
        if !offsets_fit(off, len) {
            return -EOVERFLOW;
        }
        let shared = flags & MAP_SHARED != 0;
        match files::mmap_source(t, fd as u64, shared, prot & 2 != 0) {
            Ok((data, secret)) => {
                image = files::path_of(t, fd as u64);
                // Код выпуска — только сам его файл: текст /proc и секреты
                // ядро составило при открытии, и часть его пишет программа.
                let written = !matches!(
                    data,
                    super::vm::Backing::Data(files::Data::Static(_) | files::Data::Asset(_), _)
                );
                // Отображение, доступное и на запись, кодом не бывает.
                if exec_denied(t, prot) && (written || prot & 2 != 0) {
                    return exec_refused(t);
                }
                if written && noexec_denied(t, prot, image.as_deref())
                {
                    return -EACCES;
                }
                (Some((data, off)), secret)
            }
            Err(e) => return e,
        }
    } else {
        (None, None)
    };
    let mut space = t.proc.space.lock();
    // Учитываемая память (как в Linux: запись в частное или анонимное общее
    // отображение, без MAP_NORESERVE), которой бюджету заведомо не хватит, —
    // ENOMEM сразу, а не SIGKILL при обращении.
    let accounted = prot & 2 != 0
        && flags & MAP_NORESERVE == 0
        && (flags & MAP_TYPE == MAP_PRIVATE || flags & MAP_ANONYMOUS != 0);
    if accounted && over_budget(&t.proc, &space, len) {
        return -ENOMEM;
    }
    let low = flags & MAP_32BIT != 0;
    let pages = match hint {
        Some(p) if fixed => {
            if flags & MAP_FIXED_NOREPLACE != 0 && !space.is_free(p) {
                return -EEXIST;
            }
            p
        }
        // Подсказка адреса учитывается, если там свободно.
        Some(p)
            if addr != 0
                && p.end() <= if low { super::vm::LOW_TOP } else { super::vm::MMAP_TOP }
                && space.is_free(p) =>
        {
            p
        }
        _ => match if low { space.find_free_low(len) } else { space.find_free(len) } {
            Some(p) => p,
            None => return -ENOMEM,
        },
    };
    // На месте прежних отображений — порциями, каждая сразу на своё место:
    // пустого места, которое занял бы другой поток, между ними нет.
    let over = fixed && !space.is_free(pages);
    let mut rest = pages;
    let result = loop {
        let (now, left) = if over { space.piece(rest) } else { (rest, None) };
        let source = file
            .as_ref()
            .map(|(b, off)| (b.clone(), off + (now.start() - pages.start())));
        let done = space.add_vma_file(now, Prot::from_linux(prot), source);
        match left {
            Some(left) if done.is_ok() => rest = left,
            _ => break done,
        }
        drop(space);
        super::yield_now().await;
        space = t.proc.space.lock();
    };
    if result.is_ok()
        && let Some(path) = &image
    {
        space.note_image(pages.start(), pages.end(), off, path);
    }
    drop(space);
    match result {
        Ok(()) => {
            if let Some(secret) = secret {
                secret.audit_secret_mapping(&t.proc);
            }
            pages.start() as i64
        }
        Err(e) => vm_err(e),
    }
}

/// Не поместится ли `len` байт учитываемой памяти в `memory_mib`: запрос
/// больше всего бюджета (эвристика Linux `vm.overcommit_memory = 0`
/// сравнивает так же — с объёмом всей памяти) или бюджет уже исчерпан.
/// Резервы с MAP_NORESERVE и без права записи сюда не попадают; страница
/// сверх бюджета при обращении — SIGKILL.
fn over_budget(p: &Process, space: &super::vm::AddressSpace, len: u64) -> bool {
    let (used, limit) = space.pages();
    let over = limit != 0 && (len / PAGE > limit || used >= limit);
    if over {
        crate::metrics::USER_MEMORY_DENIED.inc();
        exhausted::memory(p, used, limit, len);
    }
    over
}

/// Помещаются ли в off_t смещения всех `len` байт отображения файла с `off`:
/// тогда и смещение любой его страницы (`off + (va - start)`) не переполнится.
fn offsets_fit(off: u64, len: u64) -> bool {
    off.checked_add(len).is_some_and(|end| end <= i64::MAX as u64)
}

const MREMAP_MAYMOVE: u64 = 1;

/// mremap: уменьшение и рост области на месте, а с MREMAP_MAYMOVE, если
/// рядом занято, — перенос на свободное место (`realloc` в glibc и musl).
/// MREMAP_FIXED и MREMAP_DONTUNMAP — EINVAL. musl (pthread_getattr_np) так же измеряет стек
/// главного потока: идёт вниз по странице, пока ответ ENOMEM, до EFAULT.
async fn mremap(t: &mut Thread, old: u64, old_len: u64, new_len: u64, flags: u64) -> i64 {
    if !old.is_multiple_of(PAGE) || new_len == 0 || flags & !MREMAP_MAYMOVE != 0 {
        return -EINVAL;
    }
    let Some(new_len) = round_up(new_len) else {
        return -ENOMEM;
    };
    let mut space = t.proc.space.lock();
    let Some(cur) = Pages::new(old, old_len) else {
        return -EFAULT;
    };
    if space.vma_at(old).is_none() {
        return -EFAULT;
    }
    // Уменьшение снимает хвост, что бы в нём ни было.
    if new_len <= cur.len() {
        drop(space);
        if let Some(tail) = cur.sub(old + new_len, cur.end())
            && let Err(e) = unmap(t, tail).await
        {
            return vm_err(e);
        }
        return old as i64;
    }
    // Растёт одно отображение Linux, на месте и с переносом — по одному
    // правилу.
    let end = cur.end();
    let Some((prot, file)) = space.mapping(cur) else {
        return -EFAULT;
    };
    // Смещения всей новой области, как в `mmap`, помещаются в off_t.
    if file.as_ref().is_some_and(|(_, off)| !offsets_fit(*off, new_len)) {
        return -EINVAL;
    }
    let file = file.map(|(b, off)| (b, off + cur.len()));
    let accounted = prot.write && !matches!(file, Some((super::vm::Backing::Shared(_), _)));
    // Как у `mmap`: заведомо лишнее — ENOMEM сразу, а не SIGKILL потом.
    if accounted && over_budget(&t.proc, &space, new_len) {
        return -ENOMEM;
    }
    let grow = old
        .checked_add(new_len)
        .and_then(|e| Pages::between(end, e))
        .filter(|g| g.end() <= super::vm::MMAP_TOP && space.is_free(*g));
    let result = match grow {
        Some(grow) => space.add_vma_file(grow, prot, file).map(|()| old),
        None if flags & MREMAP_MAYMOVE == 0 => return -ENOMEM,
        None if space.piece(cur).1.is_none() => space.move_to_free(cur, new_len),
        None => {
            let begun = space.begin_move(cur, new_len);
            drop(space);
            match begun {
                Ok(mut m) => move_in_pieces(t, &mut m).await,
                Err(e) => Err(e),
            }
        }
    };
    match result {
        Ok(start) => start as i64,
        Err(e) => vm_err(e),
    }
}

/// Переносит страницы порциями и снимает прежнее отображение; ответ — новое
/// начало. Не вышло — всё возвращается на прежнее место: нового программа не
/// узнает.
async fn move_in_pieces(t: &Thread, m: &mut super::vm::Move) -> Result<u64, VmError> {
    let (new, whole) = (m.new.start(), m.old);
    let mut rest = whole;
    let mut failed = loop {
        {
            let mut space = t.proc.space.lock();
            let (now, left) = space.piece(rest);
            match (space.move_piece(m, now, false), left) {
                (Err(e), _) => break Some((e, now.start())),
                (Ok(()), Some(left)) => rest = left,
                (Ok(()), None) => break None,
            }
        }
        super::yield_now().await;
    };
    let mut left = failed.is_none().then_some(whole);
    while let Some(rest) = left {
        {
            let mut space = t.proc.space.lock();
            let (now, next) = space.piece(rest);
            // Место списку областей нужно только первой порции — на разрез
            // большей области. Нет его — страницы ещё можно вернуть.
            if let Err(e) = space.end_move(m, now, false)
                && now.start() == whole.start()
            {
                failed = Some((e, whole.end()));
                break;
            }
            left = next;
        }
        super::yield_now().await;
    }
    let Some((e, reached)) = failed else {
        return Ok(new);
    };
    let mut done = Pages::between(whole.start(), reached);
    let mut most = MOVE_BACK;
    while let Some(p) = done {
        {
            let mut space = t.proc.space.lock();
            // Таблицы — того места, откуда страницы возвращаются.
            let end = (p.start() + most).min(p.end());
            let Some(now) = p.sub(p.start(), end) else { break };
            // Другой поток снял, заменил или разрезал область: порция делится до
            // страниц, и пропадают только те, которым возвращаться некуда.
            if space.move_piece(m, now, true).is_err() && now.len() > PAGE {
                most = (now.len() / PAGE).div_ceil(2) * PAGE;
            } else {
                most = (most * 2).min(MOVE_BACK);
                done = Pages::between(end, p.end());
            }
        }
        super::yield_now().await;
    }
    let mut left = Some(m.new);
    while let Some(rest) = left {
        {
            let mut space = t.proc.space.lock();
            let (now, next) = space.piece(rest);
            // Не снялось — занятыми остаются адреса, а не память.
            let _ = space.end_move(m, now, true);
            left = next;
        }
        super::yield_now().await;
    }
    Err(e)
}

/// Сколько памяти возвращается на прежнее место за раз.
const MOVE_BACK: u64 = 32 << 20;

const MEMBARRIER_CMD_QUERY: u64 = 0;
const MEMBARRIER_CMD_GLOBAL: u64 = 1;
const MEMBARRIER_CMD_PRIVATE_EXPEDITED: u64 = 8;
/// GLOBAL, PRIVATE_EXPEDITED, REGISTER_PRIVATE_EXPEDITED.
const MEMBARRIER_SUPPORTED: u64 = 1 | 8 | 16;

/// membarrier: на ядре, где выполняется вызов, барьер — сам вход в ядро;
/// потоки этого процесса на других ядрах (`smp`) выводятся из программы и
/// ждутся. Чужие — нет и при GLOBAL: иначе вызов в цикле снимал бы с ядер
/// соседей (аудит 21 декабря 2026, К3-1); Linux при GLOBAL ждёт их, не
/// трогая. REGISTER — без действия.
fn membarrier(t: &mut Thread, cmd: u64) -> i64 {
    match cmd {
        MEMBARRIER_CMD_QUERY => MEMBARRIER_SUPPORTED as i64,
        MEMBARRIER_CMD_GLOBAL | MEMBARRIER_CMD_PRIVATE_EXPEDITED => {
            let root = t.proc.space.lock().root();
            crate::smp::barrier(root);
            0
        }
        c if c & MEMBARRIER_SUPPORTED == c && c.count_ones() == 1 => 0,
        _ => -EINVAL,
    }
}

async fn munmap(t: &mut Thread, addr: u64, len: u64) -> i64 {
    let Some(pages) = Pages::new(addr, len) else {
        return -EINVAL;
    };
    match unmap(t, pages).await {
        Ok(()) => 0,
        Err(e) => vm_err(e),
    }
}

/// Снимает отображения порциями ([`AddressSpace::piece`]).
async fn unmap(t: &Thread, pages: Pages) -> Result<(), VmError> {
    let mut rest = pages;
    loop {
        {
            let mut space = t.proc.space.lock();
            let (now, left) = space.piece(rest);
            space.unmap(now)?;
            match left {
                Some(left) => rest = left,
                None => return Ok(()),
            }
        }
        super::yield_now().await;
    }
}

async fn mprotect(t: &mut Thread, addr: u64, len: u64, prot: u64) -> i64 {
    if !addr.is_multiple_of(PAGE) {
        return -EINVAL;
    }
    if len == 0 {
        return 0;
    }
    if exec_denied(t, prot) {
        return exec_refused(t);
    }
    let Some(pages) = Pages::new(addr, len) else {
        return -ENOMEM;
    };
    let written = |space: &super::vm::AddressSpace, p| {
        prot & 4 != 0 && space.maps_written_file(p) && noexec_denied(t, prot, None)
    };
    if written(&t.proc.space.lock(), pages) {
        return -EACCES;
    }
    let mut rest = pages;
    loop {
        {
            let mut space = t.proc.space.lock();
            let (now, left) = space.piece(rest);
            // Между порциями другой поток мог отобразить здесь файл.
            if written(&space, now) {
                return -EACCES;
            }
            // Право записи получает отображение файла: ядро записей в него не
            // увидит (`changes`).
            let opened = prot & 2 != 0 && changes::watched(&t.proc) && space.maps_lasting_file(now);
            let done = space.protect(now, Prot::from_linux(prot));
            // `Fault` — дальше пропуск, но до него права уже новые.
            if opened && matches!(done, Ok(()) | Err(VmError::Fault)) {
                changes::note(t);
            }
            match done {
                Ok(()) => {}
                Err(VmError::Access) => return -EACCES,
                Err(_) => return -ENOMEM,
            }
            match left {
                Some(left) => rest = left,
                None => return 0,
            }
        }
        super::yield_now().await;
    }
}

/// `brk(0)` — текущий конец кучи; иначе сдвинуть конец. При ошибке Linux
/// возвращает прежний конец, а не errno.
async fn brk(t: &mut Thread, new: u64) -> i64 {
    loop {
        let more = match move_brk(t, new) {
            Ok(end) => return end as i64,
            Err(more) => more,
        };
        debug_assert!(more.start() >= new);
        super::yield_now().await;
    }
}

/// Шаг [`brk`]: новый конец кучи или, если она сжалась не до конца за один
/// обход, то, что ещё снять. Сжимается с конца: куча всё время цела.
fn move_brk(t: &Thread, new: u64) -> Result<u64, Pages> {
    let mut heap = t.proc.brk.lock();
    let mut space = t.proc.space.lock();
    if new == 0 || new < heap.start {
        return Ok(heap.end);
    }
    // Конец кучи за нижней половиной: отказ (раньше округление заворачивалось
    // к нулю и снимало отображение с нижней памяти процесса).
    let (Some(old_end), Some(new_end)) = (round_up(heap.end), round_up(new)) else {
        return Ok(heap.end);
    };
    if new_end > super::vm::USER_END {
        return Ok(heap.end);
    }
    if let Some(grow) = Pages::between(old_end, new_end) {
        // Куча больше всего бюджета или бюджет исчерпан — отказ (malloc
        // вернёт NULL), как у mmap.
        let size = new_end - round_up(heap.start).unwrap_or(new_end);
        if !space.is_free(grow)
            || over_budget(&t.proc, &space, size)
            || space.add_vma(grow, Prot::RW).is_err()
        {
            return Ok(heap.end);
        }
    } else if let Some(shrink) = Pages::between(new_end, old_end) {
        // Последняя порция: столько, чтобы обойти её за раз.
        let tail = shrink.end().saturating_sub(HEAP_STEP).max(shrink.start());
        let Some(tail) = Pages::between(tail, shrink.end()) else {
            return Ok(heap.end);
        };
        if space.unmap(tail).is_err() {
            return Ok(heap.end);
        }
        if let Some(more) = Pages::between(shrink.start(), tail.start()) {
            heap.end = tail.start();
            return Err(more);
        }
    }
    heap.end = new;
    Ok(new)
}

/// На сколько `brk` сжимает кучу за раз.
const HEAP_STEP: u64 = 32 << 20;

/// msync: фиксирует том /data (если он есть). Программы (WTF в Bun) зовут его
/// и чтобы узнать, отображён ли диапазон: 0 — да, ENOMEM — нет. `Ok(true)` —
/// диапазон отображён, нужна фиксация (этап 10).
fn msync(t: &mut Thread, addr: u64, len: u64) -> Result<bool, i64> {
    if !addr.is_multiple_of(PAGE) {
        return Err(-EINVAL);
    }
    if len == 0 {
        return Ok(false);
    }
    match Pages::new(addr, len) {
        Some(p) if t.proc.space.lock().is_covered(p) => Ok(true),
        _ => Err(-ENOMEM),
    }
}

/// mincore: байт на страницу, 1 — обращение к ней не ждёт диска. Ответ — по
/// таблице самого процесса: о чужих обращениях к файлу по нему не узнать.
/// `VictoriaMetrics` так выбирает между отображением и `pread`, а на отказе
/// завершается. Диапазон ограничен: вызов держит блокировку пространства.
fn mincore(t: &mut Thread, addr: u64, len: u64, out: u64) -> i64 {
    const AT_ONCE: u64 = 16 << 20;
    if !addr.is_multiple_of(PAGE) {
        return -EINVAL;
    }
    if len == 0 {
        return 0;
    }
    let Some(pages) = Pages::new(addr, len) else {
        return -ENOMEM;
    };
    if len > AT_ONCE {
        return -EAGAIN;
    }
    let mut space = t.proc.space.lock();
    if !space.is_covered(pages) {
        return -ENOMEM;
    }
    let count = len.div_ceil(PAGE);
    let mut part = [0u8; 256];
    let mut done = 0;
    while done < count {
        let n = (count - done).min(part.len() as u64);
        for (i, b) in (done..).zip(&mut part[..n as usize]) {
            *b = u8::from(space.is_mapped(addr + i * PAGE));
        }
        if space.write(out + done, &part[..n as usize]).is_err() {
            return -EFAULT;
        }
        done += n;
    }
    0
}

/// MADV_DONTNEED обнуляет страницы (следующее обращение получит нулевую),
/// MADV_FREE — так же, но только анонимные; остальные советы ни на что не
/// влияют.
async fn madvise(t: &mut Thread, addr: u64, len: u64, advice: u64) -> i64 {
    if !addr.is_multiple_of(PAGE) {
        return -EINVAL;
    }
    if len == 0 {
        return 0;
    }
    let Some(pages) = Pages::new(addr, len) else {
        return -EINVAL;
    };
    if matches!(advice, MADV_DONTNEED | MADV_FREE) {
        let mut rest = Some(pages);
        while let Some(p) = rest {
            {
                let mut space = t.proc.space.lock();
                let (now, left) = space.piece(p);
                if advice == MADV_DONTNEED {
                    space.free_pages(now);
                } else if space.free_anonymous(now).is_err() {
                    return -EINVAL;
                }
                rest = left;
            }
            if rest.is_some() {
                super::yield_now().await;
            }
        }
        // Как в Linux: пропуск в диапазоне — отказ, но совет уже выполнен.
        if !t.proc.space.lock().is_covered(pages) {
            return -ENOMEM;
        }
    }
    0
}
