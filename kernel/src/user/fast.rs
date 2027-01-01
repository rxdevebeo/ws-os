//! Системные вызовы на ядре, где идёт поток (этап 11а).
//!
//! Ядро ОС в остальном работает на CPU 0 (`smp.rs`): поток на другом ядре
//! на каждом системном вызове возвращается туда, и короткий запрос Bun —
//! `recvfrom`, `sendto`, `epoll_pwait2` — стоил двух переходов между ядрами
//! на вызов, а с переходами дешевле было держать весь Bun на CPU 0, вместе с
//! сетью и входной точкой. Здесь эти вызовы выполняются на месте, без CPU 0:
//! чтение и запись соединений с входной точкой (`net::pipe`) и установленных
//! соединений TCP, опрос готовности epoll, а ещё вызовы к файлам
//! ([`files`]): программа, которая перебирает свои каталоги, иначе делила бы
//! CPU 0 со всеми остальными.
//!
//! TCP — под блокировкой сети, как и опрос его готовности в epoll: чтение
//! освобождает окно, запись кладёт данные в буфер отправки, а кадры шлёт
//! опрос сети на CPU 0 ([`crate::net::touch`] и пробуждение CPU 0). Без
//! этого терминатор TLS, читая и записывая клиентов, жил на CPU 0 вместе с
//! сетью и входной точкой: пять вызовов на запрос HTTPS. Структуры, которые они трогают, — под `IrqMutex`
//! (таблица дескрипторов, сокет, канал, epoll, очередь исполнителя, куча),
//! а пробуждение задачи CPU 0 будит его прерыванием (`smp::notify_bsp`).
//!
//! Ожидание `epoll`, `poll`, `FUTEX_WAIT`, `nanosleep` и данных у блокирующего соединения ядра не
//! занимает, если включены очереди потоков (`smp::queue`): вызов
//! регистрирует пробуждение, оставляет [`Wait`] и отвечает
//! [`Outcome::Wait`], а после пробуждения выполняется снова и продолжает с
//! [`Wait`] (срок и запись futex — прежние). Без очередей ждёт CPU 0.
//!
//! Вызов, который нельзя выполнить здесь до конца, отдаётся CPU 0, как
//! раньше (`None`), и тогда здесь не должно остаться следов: блокирующая
//! запись без места, неустановленные TCP, UDP и
//! прочие сокеты, сигнал к доставке, выход процесса, первый вызов номера
//! после старта (его пишет в лог CPU 0), вызов вне профиля манифеста (процесс
//! завершает CPU 0), страница памяти программы, которой ещё нет.
//!
//! Память программы — обходом таблицы страниц без блокировки пространства
//! (`vm::present_phys`): пока поток на этом ядре, CPU 0 не снимает и не
//! ограничивает отображения процесса, не выведя его отсюда (`smp::evict`,
//! под блокировкой пространства — её здесь брать нельзя), так что
//! прочитанные записи таблицы живы до конца вызова.
//!
//! Последнюю ссылку на открытый файл здесь не отпускают: закрытие сокета
//! трогает сеть и лог, это работа CPU 0 ([`drain`]). Обычный файл дерева
//! закрывается на месте ([`OpenFile::is_light`]).

mod files;

use super::files::{FileKind, OpenFile};
use super::poll::EventFd;
use super::signal::ThreadSig;
use super::socket::{self, Fifo};
use super::trap::UserContext;
use super::uaddr::Pages;
use super::{Process, vm};
use crate::memory::PAGE_SIZE;
use crate::memprof::{Op, Timer};
use crate::metrics;
use crate::sync::IrqMutex;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::{Context, Waker};
use wsos_gateway::ring3;

const SYS_READ: u64 = 0;
const SYS_WRITE: u64 = 1;
const SYS_OPEN: u64 = 2;
const SYS_CLOSE: u64 = 3;
const SYS_STAT: u64 = 4;
const SYS_FSTAT: u64 = 5;
const SYS_LSTAT: u64 = 6;
const SYS_POLL: u64 = 7;
const SYS_LSEEK: u64 = 8;
const SYS_IOCTL: u64 = 16;
const SYS_PREAD64: u64 = 17;
const SYS_WRITEV: u64 = 20;
const SYS_ACCESS: u64 = 21;
const SYS_SCHED_YIELD: u64 = 24;
const SYS_MREMAP: u64 = 25;
const SYS_NANOSLEEP: u64 = 35;
const SYS_GETPID: u64 = 39;
const SYS_SENDTO: u64 = 44;
const SYS_RECVFROM: u64 = 45;
const SYS_EPOLL_WAIT: u64 = 232;
const SYS_EPOLL_PWAIT: u64 = 281;
const SYS_EPOLL_PWAIT2: u64 = 441;
const SYS_GETCWD: u64 = 79;
const SYS_READLINK: u64 = 89;
const SYS_FUTEX: u64 = 202;
const SYS_GETDENTS64: u64 = 217;
const SYS_GETSOCKNAME: u64 = 51;
const SYS_GETPEERNAME: u64 = 52;
const SYS_GETSOCKOPT: u64 = 55;
const SYS_GETRANDOM: u64 = 318;
const SYS_OPENAT: u64 = 257;
const SYS_NEWFSTATAT: u64 = 262;
const SYS_READLINKAT: u64 = 267;
const SYS_FACCESSAT: u64 = 269;
const SYS_PPOLL: u64 = 271;
const SYS_FCNTL: u64 = 72;
const SYS_STATX: u64 = 332;
const SYS_FACCESSAT2: u64 = 439;
const SYS_CLOCK_GETTIME: u64 = 228;
const SYS_CLOCK_NANOSLEEP: u64 = 230;

const EAGAIN: i64 = 11;
const ENOMEM: i64 = 12;
const ETIMEDOUT: i64 = 110;
const EFAULT: i64 = 14;
const EINVAL: i64 = 22;

/// Чем кончился вызов на этом ядре ([`syscall`]).
pub enum Outcome {
    /// Выполнен: результат для `rax`.
    Done(i64),
    /// Вызов для CPU 0; если он уже ждал, его продолжение — в [`Wait`].
    Cpu0,
    /// Ждать нечего: пробуждение зарегистрировано, продолжение — в [`Wait`].
    Wait,
    /// Выполнен (`sched_yield`): ядро — следующему потоку, если он есть.
    Yield,
}

impl Outcome {
    pub fn done(self) -> Option<i64> {
        match self {
            Outcome::Done(ret) => Some(ret),
            Outcome::Yield => Some(0),
            Outcome::Cpu0 | Outcome::Wait => None,
        }
    }
}

/// Незаконченное ожидание вызова: переживает уход потока с ядра.
pub struct Wait {
    /// Файл вызова: дескриптор могли закрыть, пока поток ждал.
    file: Option<Arc<OpenFile>>,
    /// Срок, мкс от старта, и таймер, который разбудит к нему.
    deadline: Option<u64>,
    timer: Option<crate::timer::Sleep>,
    futex: Option<super::futex::Parked>,
    /// Массив `struct pollfd`, каким он был в начале `poll`.
    polled: [u8; POLL_FDS * 8],
    /// Когда поток ушёл ждать впервые и в последний раз, мкс от старта.
    since: u64,
    parked_at: u64,
}

impl Wait {
    fn new(file: Option<Arc<OpenFile>>, deadline: Option<u64>) -> Self {
        Self {
            file,
            deadline,
            timer: None,
            futex: None,
            polled: [0; POLL_FDS * 8],
            since: 0,
            parked_at: 0,
        }
    }

    /// Поток снова на ядре: сколько он не выполнялся, мкс.
    /// Просьба CPU 0 может вернуть его в очередь, не дав продолжить вызов:
    /// следующий отсчёт — отсюда.
    pub fn resumed(&mut self) -> u64 {
        let now = crate::time::uptime_us();
        let us = now.saturating_sub(core::mem::replace(&mut self.parked_at, now));
        metrics::AP_PARK_US.add(us);
        us
    }

    fn expired(&self) -> bool {
        self.deadline.is_some_and(|d| crate::time::uptime_us() >= d)
    }

    /// Заводит таймер срока. CPU 0 будит им поток, где бы тот ни ждал.
    fn arm(&mut self, waker: &Waker) {
        if let Some(d) = self.deadline {
            let timer = self
                .timer
                .get_or_insert_with(|| crate::timer::sleep_until(d));
            // Срок уже вышел — вызывающий проверит его сам ([`Self::expired`]).
            let _ = Pin::new(timer).poll(&mut Context::from_waker(waker));
        }
    }

    /// Вызов закончен. `true` — поток на futex разбудили: отменять это
    /// пробуждение нельзя, будящий его уже сосчитал.
    fn done(mut self) -> bool {
        if self.since != 0 {
            metrics::AP_PARK_DONE.inc();
        }
        if let Some(f) = self.file.take() {
            release(f);
        }
        self.futex.take().is_some_and(super::futex::Parked::finish)
    }

    /// Вызов продолжит CPU 0 с тем же файлом и сроком ([`Self::carried`]).
    /// `true` — поток на futex уже разбудили: вызов закончен здесь.
    fn cancel(&mut self) -> bool {
        self.timer = None;
        self.futex.take().is_some_and(super::futex::Parked::finish)
    }

    /// Что CPU 0 нужно от вызова, который уже начат: файл, с которым он
    /// начат, и срок, посчитанный тогда же.
    pub fn carried(mut self) -> (Option<Arc<OpenFile>>, Option<u64>) {
        if self.since != 0 {
            metrics::AP_PARK_DONE.inc();
        }
        (self.file.take(), self.deadline)
    }
}

/// Ожидание вызова на ядре с очередями: чем будить поток и место для
/// [`Wait`].
pub struct Waiting<'a> {
    waker: Waker,
    state: &'a mut Option<Wait>,
    sleep: bool,
}

impl<'a> Waiting<'a> {
    pub fn new(waker: Waker, state: &'a mut Option<Wait>) -> Self {
        Self {
            waker,
            state,
            sleep: false,
        }
    }

    /// Пробуждение зарегистрировано, условие после этого проверено: ждать.
    fn sleep(&mut self, mut wait: Wait) {
        wait.parked_at = crate::time::uptime_us();
        if wait.since == 0 {
            wait.since = wait.parked_at;
        }
        *self.state = Some(wait);
        self.sleep = true;
    }

    /// Вызов доделает CPU 0. Если он уже ждал — с тем же файлом и сроком: под
    /// номером дескриптора теперь может быть другой файл.
    fn hand_over(&mut self, wait: Wait) -> Option<i64> {
        if wait.since != 0 {
            *self.state = Some(wait);
        } else {
            wait.done();
        }
        None
    }
}

/// Процесс и сигналы потока для вызовов на другом ядре; пустые — только CPU 0.
#[derive(Clone, Copy)]
pub struct Owner {
    proc: *const Process,
    sig: *const ThreadSig,
}

impl Owner {
    pub const NONE: Owner = Owner {
        proc: core::ptr::null(),
        sig: core::ptr::null(),
    };

    /// Указатели живут, пока живы `proc` и `sig` (их держит задача потока,
    /// пока она ждёт задание другого ядра).
    pub fn new(proc: &Arc<Process>, sig: &Arc<ThreadSig>) -> Self {
        Owner {
            proc: Arc::as_ptr(proc),
            sig: Arc::as_ptr(sig),
        }
    }
}

/// Потоку пора на CPU 0, не дожидаясь конца кванта: сигнал к доставке или
/// выход процесса.
///
/// # Safety
/// `owner` — процесс и сигналы потока из задания, живые до его конца.
pub unsafe fn needs_cpu0(owner: Owner) -> bool {
    if owner.proc.is_null() {
        return false;
    }
    // SAFETY: см. контракт.
    let (proc, sig) = unsafe { (&*owner.proc, &*owner.sig) };
    proc.exiting() || sig.deliverable() != 0 || proc.prof_expired()
}

/// Поток ушёл ждать в вызове `nr` или вернулся из ожидания (`None`) —
/// для [`Process::describe_calls`].
///
/// # Safety
/// Как у [`needs_cpu0`].
pub unsafe fn calling(owner: Owner, nr: Option<u64>) {
    if !owner.proc.is_null() {
        // SAFETY: см. контракт.
        unsafe { &*owner.sig }.calling(nr, crate::time::uptime_us());
    }
}

/// Номер процесса (для профиля).
///
/// # Safety
/// Как у [`needs_cpu0`].
pub unsafe fn pid(owner: Owner) -> u32 {
    if owner.proc.is_null() {
        return 0;
    }
    // SAFETY: см. контракт.
    unsafe { (*owner.proc).pid }
}

/// Номер программы потока: один у её экземпляров и потоков
/// (`speculation::run`).
///
/// # Safety
/// Как у [`needs_cpu0`].
pub unsafe fn program(owner: Owner) -> u64 {
    if owner.proc.is_null() {
        return 0;
    }
    // SAFETY: см. контракт.
    unsafe { &*owner.proc }.program_id()
}

/// Номер программы для очереди ядер (`runq`).
///
/// # Safety
/// Как у [`needs_cpu0`].
pub unsafe fn program_number(owner: Owner) -> u8 {
    if owner.proc.is_null() {
        return 0;
    }
    // SAFETY: см. контракт.
    unsafe { &*owner.proc }.cpu.number
}

/// Делит ли поток ядра с другими на равных: процесс HTTP и терминатор TLS
/// отвечают за всех, и отработанный квант их назад не ставит.
///
/// # Safety
/// Как у [`needs_cpu0`].
pub unsafe fn shares_cpu(owner: Owner) -> bool {
    // SAFETY: см. контракт.
    !owner.proc.is_null() && unsafe { &*owner.proc }.cpu.limited()
}

/// Бюджет программы потока на этот период кончился.
///
/// # Safety
/// Как у [`needs_cpu0`].
pub unsafe fn exhausted(owner: Owner) -> bool {
    // SAFETY: см. контракт.
    !owner.proc.is_null() && unsafe { &*owner.proc }.cpu.exhausted()
}

/// Записывает `us` мкс на бюджет программы потока; `true` — бюджет
/// исчерпан, потоку пора вернуться на CPU 0 (там он подождёт пополнения).
///
/// # Safety
/// Как у [`needs_cpu0`].
pub unsafe fn charge(owner: Owner, us: u64) -> bool {
    if owner.proc.is_null() {
        return false;
    }
    // SAFETY: см. контракт.
    unsafe { &*owner.proc }
        .cpu
        .charge(us, super::cpu::Source::Ap)
}

/// Готовый поток ждёт ядра (`on`) или дождался; `now` — мкс от старта.
///
/// # Safety
/// Как у [`needs_cpu0`].
pub unsafe fn waits_cpu(owner: Owner, on: bool, now: u64) {
    if !super::pressure::ENABLED || owner.proc.is_null() {
        return;
    }
    // SAFETY: см. контракт.
    let gauge = &unsafe { &*owner.proc }.cpu.pressure.cpu;
    if on {
        gauge.enter(now);
    } else {
        gauge.leave(now);
    }
}

/// Гипервизор отнял `us` мкс у потока на другом ядре.
///
/// # Safety
/// Как у [`needs_cpu0`].
pub unsafe fn stolen(owner: Owner, us: u64) {
    if !owner.proc.is_null() {
        // SAFETY: см. контракт.
        unsafe { &*owner.proc }.cpu.pressure.stolen(us);
    }
}

/// Время потока на другом ядре — на счёт процесса (`CLOCK_PROCESS_CPUTIME_ID`).
///
/// # Safety
/// Как у [`needs_cpu0`].
pub unsafe fn account(owner: Owner, us: u64) {
    if !owner.proc.is_null() {
        // SAFETY: см. контракт.
        unsafe { &*owner.proc }
            .cpu_us
            .fetch_add(us, Ordering::Relaxed);
    }
}

/// Вызов, который другое ядро может выполнить само (поток с такими
/// вызовами стоит отдавать другому ядру и без долгого счёта).
pub fn eligible(nr: u64) -> bool {
    matches!(
        nr,
        SYS_READ
            | SYS_WRITE
            | SYS_WRITEV
            | SYS_MREMAP
            | SYS_SENDTO
            | SYS_RECVFROM
            | SYS_GETSOCKNAME
            | SYS_GETPEERNAME
            | SYS_GETSOCKOPT
            | SYS_GETRANDOM
            | SYS_EPOLL_WAIT
            | SYS_EPOLL_PWAIT
            | SYS_EPOLL_PWAIT2
            | SYS_POLL
            | SYS_PPOLL
            | SYS_FUTEX
            | SYS_SCHED_YIELD
            | SYS_CLOCK_GETTIME
            | SYS_NANOSLEEP
            | SYS_CLOCK_NANOSLEEP
            | SYS_GETPID
            | SYS_FCNTL
            | SYS_OPEN
            | SYS_CLOSE
            | SYS_STAT
            | SYS_FSTAT
            | SYS_LSTAT
            | SYS_LSEEK
            | SYS_IOCTL
            | SYS_PREAD64
            | SYS_ACCESS
            | SYS_GETCWD
            | SYS_READLINK
            | SYS_GETDENTS64
            | SYS_OPENAT
            | SYS_NEWFSTATAT
            | SYS_READLINKAT
            | SYS_FACCESSAT
            | SYS_STATX
            | SYS_FACCESSAT2
            | ring3::SYSCALL
    )
}

/// Выполняет системный вызов из `ctx` на этом ядре. `waiting` — куда уйти
/// ждать (`None` — ждёт CPU 0); непустое ожидание в нём — продолжение этого же
/// вызова после пробуждения.
///
/// # Safety
/// `owner` — процесс и сигналы потока из задания, живые до его конца;
/// `pml4` — таблица этого процесса, загруженная на этом ядре.
pub unsafe fn syscall(
    ctx: &UserContext,
    owner: Owner,
    pml4: u64,
    mut waiting: Option<&mut Waiting>,
) -> Outcome {
    if owner.proc.is_null() {
        return Outcome::Cpu0;
    }
    // SAFETY: см. контракт.
    let (proc, sig) = unsafe { (&*owner.proc, &*owner.sig) };
    let r = call(ctx, proc, sig, pml4, waiting.as_deref_mut());
    let state = waiting.filter(|w| w.state.is_some());
    match (r, state) {
        (Some(ret), None) => {
            let nr = ctx.gprs.rax;
            metrics::USER_SYSCALLS.inc();
            metrics::AP_SYSCALLS.inc();
            proc.syscalls.count(nr);
            proc.io.done(nr, ret);
            if nr == SYS_SCHED_YIELD {
                Outcome::Yield
            } else {
                Outcome::Done(ret)
            }
        }
        (None, None) => Outcome::Cpu0,
        (None, Some(w)) if w.sleep => Outcome::Wait,
        // Вызов ушёл на CPU 0, уже начав ждать: продолжение остаётся в
        // [`Wait`], его заберёт поток.
        (None, Some(w)) => {
            if w.state.as_mut().is_some_and(Wait::cancel) {
                if let Some(wait) = w.state.take() {
                    wait.done();
                }
                Outcome::Done(0)
            } else {
                Outcome::Cpu0
            }
        }
        (Some(_), Some(_)) => unreachable!("finished call keeps waiting"),
    }
}

fn call(
    ctx: &UserContext,
    proc: &Process,
    sig: &ThreadSig,
    pml4: u64,
    w: Option<&mut Waiting>,
) -> Option<i64> {
    let g = &ctx.gprs;
    let nr = g.rax;
    if !eligible(nr) || proc.exiting() || sig.deliverable() != 0 {
        return None;
    }
    // Первый вызов номера после старта CPU 0 пишет в лог.
    if proc.ready.load(Ordering::Relaxed)
        && proc.after_ready[(nr / 64) as usize].load(Ordering::Relaxed) & (1 << (nr % 64)) == 0
    {
        return None;
    }
    let sealed = proc.is_sealed();
    let profile = match &proc.policy.sealed {
        Some(p) if sealed => p,
        _ => &proc.policy.profile,
    };
    // Вызов, снятый после запечатывания (`seal_dropped`), — на CPU 0: там
    // отказ и его учёт (аудит 2026-12-16, M11).
    if sealed
        && nr < 512
        && proc.seal_dropped[(nr / 64) as usize].load(Ordering::Relaxed) & (1 << (nr % 64)) != 0
    {
        return None;
    }
    if profile.check(nr, [g.rdi, g.rsi]) != wsos_manifest::profile::Verdict::Allow {
        return None;
    }
    let mem = Mem(pml4);
    // `int dirfd`: старшие 32 бита регистра не значат ничего.
    let dirfd = i64::from(g.rdi as i32);
    match nr {
        // Ждавший вызов — чтение сокета.
        SYS_READ
            if w.as_ref().is_none_or(|w| w.state.is_none())
                && let Some(r) = read_plain(proc, &mem, g.rdi, g.rsi, g.rdx) =>
        {
            r
        }
        SYS_OPEN => files::open(proc, &mem, files::CWD, g.rdi, g.rsi),
        SYS_OPENAT => files::open(proc, &mem, dirfd, g.rsi, g.rdx),
        SYS_CLOSE => files::close(proc, g.rdi),
        SYS_STAT => files::stat(proc, &mem, files::CWD, g.rdi, g.rsi, 0),
        SYS_LSTAT => files::stat(proc, &mem, files::CWD, g.rdi, g.rsi, 0x100),
        SYS_NEWFSTATAT => files::stat(proc, &mem, dirfd, g.rsi, g.rdx, g.r10),
        SYS_STATX => files::statx(proc, &mem, dirfd, g.rsi, g.rdx, g.r10, g.r8),
        SYS_FSTAT => files::fstat(proc, &mem, g.rdi, g.rsi),
        SYS_LSEEK => files::seek(proc, g.rdi, g.rsi, g.rdx),
        SYS_IOCTL => files::ioctl(proc, g.rdi, g.rsi),
        SYS_PREAD64 => files::pread(proc, &mem, g.rdi, g.rsi, g.rdx, g.r10),
        SYS_ACCESS => files::access(proc, &mem, files::CWD, g.rdi, g.rsi),
        SYS_FACCESSAT | SYS_FACCESSAT2 => files::access(proc, &mem, dirfd, g.rsi, g.rdx),
        SYS_READLINK => files::readlink(proc, &mem, files::CWD, g.rdi, g.rsi, g.rdx),
        SYS_READLINKAT => files::readlink(proc, &mem, dirfd, g.rsi, g.rdx, g.r10),
        SYS_GETDENTS64 => files::getdents(proc, &mem, g.rdi, g.rsi, g.rdx),
        SYS_GETCWD => files::getcwd(proc, &mem, g.rdi, g.rsi),
        SYS_RECVFROM => recv(proc, sig, &mem, g.rdi, g.rsi, g.rdx, g.r10, g.r8, Fifo::None, w),
        SYS_READ => recv(proc, sig, &mem, g.rdi, g.rsi, g.rdx, 0, 0, Fifo::Read, w),
        SYS_CLOCK_GETTIME => clock_gettime(&mem, g.rdi, g.rsi),
        SYS_NANOSLEEP => nanosleep(proc, sig, &mem, g.rdi, false, w),
        // Сон по часам, которые переводят, и по часам процессора — на CPU 0.
        SYS_CLOCK_NANOSLEEP
            if matches!(g.rdi, CLOCK_MONOTONIC | CLOCK_BOOTTIME)
                || g.rdi == CLOCK_REALTIME && g.rsi & TIMER_ABSTIME == 0 =>
        {
            nanosleep(proc, sig, &mem, g.rdx, g.rsi & TIMER_ABSTIME != 0, w)
        }
        SYS_GETPID => Some(i64::from(proc.pid)),
        SYS_FCNTL => fcntl(proc, &mem, g.rdi, g.rsi, g.rdx),
        SYS_SENDTO => send(proc, &mem, g.rdi, g.rsi, g.rdx, g.r10, g.r8),
        SYS_WRITE => write(proc, &mem, g.rdi, g.rsi, g.rdx),
        SYS_WRITEV => writev(proc, &mem, g.rdi, g.rsi, g.rdx),
        SYS_GETSOCKNAME => socket_name(proc, &mem, g.rdi, g.rsi, g.rdx, false),
        SYS_GETPEERNAME => socket_name(proc, &mem, g.rdi, g.rsi, g.rdx, true),
        SYS_GETSOCKOPT => getsockopt(proc, &mem, g.rdi, g.rsi, g.rdx, g.r10, g.r8),
        SYS_GETRANDOM => getrandom(&mem, g.rdi, g.rsi, g.rdx),
        SYS_MREMAP => mremap(proc, g.rdi, g.rsi, g.rdx, g.r10),
        SYS_EPOLL_WAIT | SYS_EPOLL_PWAIT => {
            let timeout = if (g.r10 as i32) < 0 {
                None
            } else {
                Some(u64::from(g.r10 as u32) * 1_000)
            };
            let sigmask = if nr == SYS_EPOLL_PWAIT { g.r8 } else { 0 };
            same_mask(&mem, sig, sigmask)?;
            epoll(proc, sig, &mem, g.rdi, g.rsi, g.rdx, timeout, sigmask, w)
        }
        SYS_EPOLL_PWAIT2 => {
            // Тайм-аут — struct timespec или NULL (ждать всегда).
            let timeout = match g.r10 {
                0 => None,
                ts => Some(read_timespec(&mem, ts)?),
            };
            same_mask(&mem, sig, g.r8)?;
            epoll(proc, sig, &mem, g.rdi, g.rsi, g.rdx, timeout, g.r8, w)
        }
        SYS_POLL => {
            let timeout = ((g.rdx as i32) >= 0).then_some(u64::from(g.rdx as u32) * 1_000);
            poll(proc, sig, &mem, g.rdi, g.rsi, timeout, w)
        }
        SYS_PPOLL => {
            let timeout = match g.rdx {
                0 => None,
                ts => Some(read_timespec(&mem, ts)?),
            };
            same_mask(&mem, sig, g.r10)?;
            poll(proc, sig, &mem, g.rdi, g.rsi, timeout, w)
        }
        SYS_SCHED_YIELD => Some(0),
        SYS_FUTEX => futex(
            proc,
            sig,
            &mem,
            g.rdi,
            g.rsi as u32,
            g.rdx as u32,
            g.r10,
            g.r9 as u32,
            w,
        ),
        // Вызовы процесса HTTP чужой программе не достаются и по короткому пути.
        ring3::SYSCALL if !proc.is_http() => None,
        ring3::SYSCALL if g.rdi == ring3::Op::Read as u64 => {
            let len = (g.r8 as usize).min(ring3::MAX_IO);
            if !mem.writable(g.rdx, len) {
                return None;
            }
            use crate::gateway::ring3::{Direct, transfer_direct};
            // Страницы проверены, и `rdx + at` не переполнится.
            let take = &mut |data: &[u8], at: usize| mem.write(g.rdx + at as u64, data);
            if let Some(r) = transfer_direct(proc, g.rsi, len, Direct::Take(take)) {
                return r;
            }
            let copy = &mut |data: &mut [u8]| mem.write(g.rdx, data);
            crate::gateway::ring3::transfer(proc, true, g.rsi, len, false, copy)
        }
        ring3::SYSCALL if g.rdi == ring3::Op::Write as u64 => {
            use crate::gateway::ring3::{Direct, transfer_direct};
            let put = &mut |data: &mut [u8], at: usize| {
                let from = g.rdx.checked_add(at as u64);
                from.is_some_and(|from| mem.read(from, data))
            };
            if let Some(r) = transfer_direct(proc, g.rsi, g.r8 as usize, Direct::Put(put)) {
                return r;
            }
            let copy = &mut |data: &mut [u8]| mem.read(g.rdx, data);
            crate::gateway::ring3::transfer(proc, false, g.rsi, g.r8 as usize, g.r10 != 0, copy)
        }
        ring3::SYSCALL => {
            let mut buf = [0; ring3::MAX_BUF];
            let buf = &mut buf[..(g.r8 as usize).min(ring3::MAX_BUF)];
            // Отказать после вызова уже нельзя: место под ответ — до него.
            if !mem.writable(g.r10, buf.len()) || !mem.read(g.r10, buf) {
                return None;
            }
            let (ret, n) = crate::gateway::ring3::call(proc, [g.rdi, g.rsi, g.rdx], buf);
            mem.write(g.r10, &buf[..n]);
            Some(ret)
        }
        _ => None,
    }
}

/// Рост на месте, для которого места нет: `ENOMEM`, а где области нет —
/// `EFAULT`. Так musl ищет конец стека главного потока (`pthread_getattr_np`):
/// по вызову на страницу, 8192 на 32 МиБ. Всё, что меняет отображения, — на
/// CPU 0 ([`super::syscall`]), как и занятое пространство: его владелец может
/// ждать вывода этого ядра (`smp::evict`).
fn mremap(proc: &Process, old: u64, old_len: u64, new_len: u64, flags: u64) -> Option<i64> {
    if flags != 0 || !old.is_multiple_of(PAGE_SIZE) {
        return None;
    }
    let cur = Pages::new(old, old_len)?;
    let end = old
        .checked_add(new_len)?
        .checked_next_multiple_of(PAGE_SIZE)?;
    if end <= cur.end() {
        return None;
    }
    let space = proc.space.try_lock()?;
    let Some(area) = space.vma_at(old) else {
        return Some(-EFAULT);
    };
    if area.end < cur.end() {
        return None;
    }
    let grow = Pages::between(cur.end(), end)?;
    (!space.is_free(grow)).then_some(-ENOMEM)
}

/// Часы реального и монотонного времени; время процессора — на CPU 0
/// (его ведёт задача потока).
fn clock_gettime(mem: &Mem, clock: u64, addr: u64) -> Option<i64> {
    let us = super::syscall::shared_clock_us(clock)?;
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&(us / 1_000_000).to_le_bytes());
    b[8..].copy_from_slice(&(us % 1_000_000 * 1_000).to_le_bytes());
    mem.write(addr, &b).then_some(0)
}

/// Память программы через её таблицу страниц (только уже отображённые страницы).
struct Mem(u64);

/// С такого куска копия в соединение идёт мимо кэша ([`Mem::read_out`]).
const STREAM_FROM: usize = 16 * 1024;

impl Mem {
    fn read(&self, va: u64, out: &mut [u8]) -> bool {
        vm::present_copy(self.0, va, out.len(), false, |phys, off, n| {
            // SAFETY: кадр программы через отображение памяти ядра.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    crate::memory::phys_to_virt(phys) as *const u8,
                    out[off..].as_mut_ptr(),
                    n,
                )
            }
        })
    }

    /// Слово, которое меняют потоки на других ядрах: одним чтением, адрес
    /// кратен 4 (`AddressSpace::read_word`).
    fn word(&self, va: u64) -> Option<u32> {
        let mut value = 0;
        vm::present_copy(self.0, va, 4, false, |phys, _, _| value = vm::load_word(phys))
            .then_some(value)
    }

    /// Как [`Self::read`], но большой кусок — мимо кэша: он ложится в буфер
    /// соединения, который только что прочитало другое ядро, и обычная запись
    /// забирала бы у него каждую строку (замер на AMD EPYC — 3 ГБ/с против 15).
    fn read_out(&self, va: u64, out: &mut [u8]) -> bool {
        if out.len() < STREAM_FROM {
            return self.read(va, out);
        }
        vm::present_copy(self.0, va, out.len(), false, |phys, off, n| {
            let to = out[off..off + n].as_mut_ptr();
            // SAFETY: `n` байт кадра программы через отображение памяти ядра.
            unsafe {
                smoltcp::wire::copy_uncached(to, crate::memory::phys_to_virt(phys) as *const u8, n)
            }
        })
    }

    fn write(&self, va: u64, data: &[u8]) -> bool {
        vm::present_copy(self.0, va, data.len(), true, |phys, off, n| {
            // SAFETY: см. read.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    data[off..].as_ptr(),
                    crate::memory::phys_to_virt(phys) as *mut u8,
                    n,
                )
            }
        })
    }

    /// Все страницы `[va, va + len)` есть и доступны программе на запись.
    fn writable(&self, va: u64, len: usize) -> bool {
        vm::present_copy(self.0, va, len, true, |_, _, _| {})
    }
}

/// Файл `fd` процесса.
fn file(proc: &Process, fd: u64) -> Option<Arc<OpenFile>> {
    proc.files.lock().get(fd)
}

/// Чтение обычного файла и eventfd; внешний `None` — под `fd` не они.
fn read_plain(proc: &Process, mem: &Mem, fd: u64, buf: u64, len: u64) -> Option<Option<i64>> {
    let f = file(proc, fd)?;
    let r = if let FileKind::EventFd(e) = &f.kind {
        Some(read_event(mem, e, f.nonblocking(), buf, len))
    } else {
        f.is_plain().then(|| files::read(mem, &f, buf, len, None))
    };
    release(f);
    r
}

/// Чтение eventfd. Пустой блокирующий ждёт на CPU 0.
fn read_event(mem: &Mem, e: &EventFd, nonblocking: bool, buf: u64, len: u64) -> Option<i64> {
    // Место — до чтения: взятое значение обратно не вернуть.
    if len < 8 || !mem.writable(buf, 8) {
        return None;
    }
    match e.take() {
        Some(v) => mem.write(buf, &v.to_le_bytes()).then_some(8),
        None => nonblocking.then_some(-EAGAIN),
    }
}

/// Запись в eventfd. Переполнение и неверное значение — на CPU 0.
fn write_event(mem: &Mem, e: &EventFd, buf: u64, len: u64) -> Option<i64> {
    let mut b = [0u8; 8];
    if len < 8 || !mem.read(buf, &mut b) {
        return None;
    }
    let v = u64::from_le_bytes(b);
    (v != u64::MAX && e.add(v)).then_some(8)
}

/// Соединение с входной точкой (`net::pipe`) или установленное TCP —
/// только такие сокеты здесь; `true` — TCP, и сеть надо известить
/// ([`touched`]). `end` — какой конец канала `pipe2` годится вызову: с другим
/// отказывает CPU 0.
fn stream_socket(f: &OpenFile, end: Fifo) -> Option<(&socket::Socket, bool)> {
    match &f.kind {
        FileKind::Socket(s) if !s.copies_directly() => None,
        FileKind::Socket(s) if ![Fifo::None, end].contains(&s.fifo()) => None,
        FileKind::Socket(s) if s.is_pipe() => Some((s, false)),
        FileKind::Socket(s) if s.is_tcp() => Some((s, !s.is_boxed())),
        _ => None,
    }
}

/// После чтения или записи TCP: опрос сети на CPU 0 (окно, отправка).
fn touched(tcp: bool) {
    if tcp {
        crate::net::touch();
        crate::smp::notify_bsp();
    }
}

const MSG_PEEK: u64 = 2;
const MSG_DONTWAIT: u64 = 0x40;
const MSG_NOSIGNAL: u64 = 0x4000;
/// За один вызов копируется не больше, как и на CPU 0.
const MAX_COPY: usize = 1 << 20;

/// Взгляд на первые байты соединения без чтения и без ожидания. Так PHP перед
/// каждым запросом к базе и Redis проверяет, живо ли соединение, — по одному
/// байту. Длинный взгляд и ожидание — на CPU 0.
fn peek(
    proc: &Process,
    mem: &Mem,
    fd: u64,
    buf: u64,
    len: u64,
    flags: u64,
    addr: u64,
) -> Option<i64> {
    let mut data = [0u8; 256];
    let out = data.get_mut(..len as usize).filter(|d| !d.is_empty())?;
    if addr != 0 || flags & !(MSG_PEEK | MSG_DONTWAIT | MSG_NOSIGNAL) != 0 {
        return None;
    }
    let f = file(proc, fd)?;
    let r = stream_socket(&f, Fifo::None)
        .filter(|_| flags & MSG_DONTWAIT != 0 || f.nonblocking())
        .and_then(|(s, _)| match s.recv_from(out, true) {
            Ok((n, _)) => mem.write(buf, &out[..n]).then_some(n as i64),
            Err(e) => Some(e),
        });
    release(f);
    r
}

/// Флаги дескриптора и открытого файла, блокировки обычного файла
/// ([`super::locks::fcntl_here`]). `F_DUPFD` и смена флагов не у сокета
/// (`O_APPEND`) — на CPU 0.
fn fcntl(proc: &Process, mem: &Mem, fd: u64, cmd: u64, arg: u64) -> Option<i64> {
    match cmd {
        super::files::F_GETFD => proc.files.lock().cloexec(fd).map(i64::from),
        super::files::F_GETFL | super::files::F_SETFL => {
            let f = file(proc, fd)?;
            let r = if cmd == super::files::F_GETFL {
                Some(super::files::status_flags(&f))
            } else {
                matches!(f.kind, FileKind::Socket(_)).then(|| super::files::set_status_flags(&f, arg))
            };
            release(f);
            r
        }
        _ => {
            let f = file(proc, fd)?;
            let read = |b: &mut [u8]| mem.read(arg, b);
            let write = |b: &[u8]| mem.write(arg, b);
            let r = super::locks::fcntl_here(proc, fd, &f, cmd, read, write);
            release(f);
            r
        }
    }
}

/// recvfrom/read из соединения с входной точкой.
#[allow(clippy::too_many_arguments)]
fn recv(
    proc: &Process,
    sig: &ThreadSig,
    mem: &Mem,
    fd: u64,
    buf: u64,
    len: u64,
    flags: u64,
    addr: u64,
    end: Fifo,
    mut w: Option<&mut Waiting>,
) -> Option<i64> {
    if flags & MSG_PEEK != 0 {
        return peek(proc, mem, fd, buf, len, flags, addr);
    }
    // Адрес отправителя и прочие флаги — на CPU 0. `MSG_NOSIGNAL` для чтения
    // ничего не значит, но с ним читает каждый запрос Bun.
    if addr != 0 || flags & !(MSG_DONTWAIT | MSG_NOSIGNAL) != 0 {
        return None;
    }
    // Ждавший вызов читает тот же файл, даже если дескриптор уже закрыт.
    let wait = match w.as_mut().and_then(|w| w.state.take()) {
        Some(wait) => wait,
        None => Wait::new(Some(file(proc, fd)?), None),
    };
    let f = wait.file.as_ref()?;
    let read = || {
        let (s, tcp) = stream_socket(f, end)?;
        let r = s.recv_with((len as usize).min(MAX_COPY), |part, at| {
            mem.write(buf.wrapping_add(at as u64), part)
        });
        if matches!(r, Ok(got) if got > 0) {
            touched(tcp);
        }
        match r {
            Ok(got) => Some(got as i64),
            // Страницы приёмника нет: всё ещё в соединении, прочитает CPU 0.
            Err(e) if e == -EFAULT => None,
            Err(e) => Some(e),
        }
    };
    let blocking = flags & MSG_DONTWAIT == 0 && !f.nonblocking();
    let empty = |r: &Option<i64>| *r == Some(-EAGAIN) && blocking;
    let mut r = read();
    if empty(&r) {
        // Срок SO_RCVTIMEO и ожидание без очередей — на CPU 0.
        let limited = socket::timeout_us(f, false).is_some();
        let Some(w) = w.filter(|_| !limited || wait.since != 0) else {
            wait.done();
            return None;
        };
        if limited {
            return w.hand_over(wait);
        }
        // Сокет, а не epoll: памяти о пройденных не нужно.
        super::poll::register(f, &w.waker, &mut super::poll::Pass::default());
        watch_signals(proc, sig, &w.waker);
        // Данные и сигнал могли прийти до регистрации.
        r = read();
        if empty(&r) {
            if !interrupted(proc, sig) {
                w.sleep(wait);
                return None;
            }
            return w.hand_over(wait);
        }
        if r.is_none() {
            return w.hand_over(wait);
        }
    } else if r.is_none()
        && let Some(w) = w
    {
        return w.hand_over(wait);
    }
    wait.done();
    r
}

/// Обнулённый буфер из кучи на время вызова.
fn buffer(len: usize) -> Option<Vec<u8>> {
    let timer = Timer::start(Op::Buffer);
    let data = crate::memory::try_zeroed(len);
    timer.stop();
    data
}

/// Больше за один вызов в лог отсюда не пишется.
const MAX_LOG: usize = 4096;

/// Запись частей в лог (stdout и stderr программы) одним куском.
fn write_log(
    proc: &Process,
    mem: &Mem,
    f: &OpenFile,
    stream: super::Stream,
    parts: impl Iterator<Item = (u64, u64)> + Clone,
) -> Option<i64> {
    let total = parts
        .clone()
        .fold(0u64, |sum, (_, len)| sum.saturating_add(len));
    if total > MAX_LOG as u64 || f.check_access(true, false).is_err() {
        return None;
    }
    let mut text = buffer(total as usize)?;
    let mut at = 0;
    for (base, len) in parts {
        let end = at + len as usize;
        if !mem.read(base, &mut text[at..end]) {
            return None;
        }
        at = end;
    }
    proc.output(stream, &text);
    Some(total as i64)
}

/// Соединение внутри машины: о нём всё известно без сети. Канал `pipe2` — не
/// сокет, ему отказывает CPU 0.
fn pipe_of(f: &OpenFile) -> Option<&socket::Socket> {
    match &f.kind {
        FileKind::Socket(s) if s.is_pipe() && s.fifo() == Fifo::None => Some(s),
        _ => None,
    }
}

/// `value` по адресу `addr`, в `lenp` — `len` (было — место программы).
fn put_sized(mem: &Mem, addr: u64, lenp: u64, value: &[u8], full: bool) -> Option<i64> {
    let mut cap = [0u8; 4];
    if addr == 0 || !mem.read(lenp, &mut cap) || !mem.writable(lenp, 4) {
        return None;
    }
    let cap = usize::try_from(i32::from_le_bytes(cap)).ok()?;
    let n = cap.min(value.len());
    let len = if full { value.len() } else { n };
    (mem.write(addr, &value[..n]) && mem.write(lenp, &(len as u32).to_le_bytes())).then_some(0)
}

/// getsockname и getpeername; в `lenp` — полный размер адреса.
fn socket_name(
    proc: &Process,
    mem: &Mem,
    fd: u64,
    addr: u64,
    lenp: u64,
    peer: bool,
) -> Option<i64> {
    let f = file(proc, fd)?;
    let r = pipe_of(&f).and_then(|s| {
        let (port, ip) = if peer { s.peer()? } else { s.local() };
        put_sized(mem, addr, lenp, &socket::encode_addr(s.family, port, ip), true)
    });
    release(f);
    r
}

/// getsockopt; в `lenp` — сколько записано.
fn getsockopt(
    proc: &Process,
    mem: &Mem,
    fd: u64,
    level: u64,
    opt: u64,
    val: u64,
    lenp: u64,
) -> Option<i64> {
    if val == 0 || lenp == 0 {
        return None;
    }
    let f = file(proc, fd)?;
    let r = pipe_of(&f).and_then(|s| match socket::option_value(s, proc.pid, level, opt) {
        Ok((value, len)) => put_sized(mem, val, lenp, &value[..len], false),
        Err(e) => Some(e),
    });
    release(f);
    r
}

/// Ключи и номера; длиннее — на CPU 0.
const MAX_RANDOM: usize = 256;

fn getrandom(mem: &Mem, buf: u64, len: u64, flags: u64) -> Option<i64> {
    if len > MAX_RANDOM as u64 || flags as u32 & !7 != 0 || flags & 6 == 6 {
        return None;
    }
    let mut data = [0u8; MAX_RANDOM];
    let data = &mut data[..len as usize];
    if !mem.writable(buf, data.len()) || crate::rng::fill(data).is_err() {
        return None;
    }
    mem.write(buf, data).then_some(len as i64)
}

/// write в соединение, eventfd или лог.
fn write(proc: &Process, mem: &Mem, fd: u64, buf: u64, len: u64) -> Option<i64> {
    let f = file(proc, fd)?;
    let r = match &f.kind {
        FileKind::EventFd(e) => write_event(mem, e, buf, len),
        FileKind::Log(stream) => write_log(proc, mem, &f, *stream, core::iter::once((buf, len))),
        _ => send_file(mem, &f, buf, len, 0, Fifo::Write),
    };
    release(f);
    r
}

/// sendto в соединение.
fn send(
    proc: &Process,
    mem: &Mem,
    fd: u64,
    buf: u64,
    len: u64,
    flags: u64,
    addr: u64,
) -> Option<i64> {
    if addr != 0 || flags & !(MSG_DONTWAIT | MSG_NOSIGNAL) != 0 {
        return None;
    }
    let f = file(proc, fd)?;
    let r = send_file(mem, &f, buf, len, flags, Fifo::None);
    release(f);
    r
}

/// Столько байт записи копируется под одной блокировкой соединения.
const WRITE_PIECE: usize = 512 * 1024;

fn send_file(mem: &Mem, f: &OpenFile, buf: u64, len: u64, flags: u64, end: Fifo) -> Option<i64> {
    let (s, tcp) = stream_socket(f, end)?;
    // Не больше места в канале или буфере отправки: лишнее всё равно не
    // запишется. Большая запись — кусками: блокировка соединения между ними
    // свободна, а программа получает один ответ на всё, что вошло.
    let mut done = 0u64;
    let r = loop {
        let size = s.write_size(len - done).min(if tcp { WRITE_PIECE } else { usize::MAX });
        let r = s.send_with(size, |part, at| {
            mem.read_out(buf.wrapping_add(done + at as u64), part)
        });
        match r {
            Ok(n) => {
                done += n as u64;
                if n < size || n == 0 || done >= len || !tcp {
                    break Ok(done as usize);
                }
            }
            // Уже вошедшее важнее: ошибку покажет следующая запись.
            Err(_) if done > 0 => break Ok(done as usize),
            Err(e) => break Err(e),
        }
    };
    sent(r, tcp, flags, f)
}

/// Итог записи: EAGAIN блокирующего сокета — ждать на CPU 0; страницы
/// программы нет (не записано ничего) — тоже туда.
fn sent(r: Result<usize, i64>, tcp: bool, flags: u64, f: &OpenFile) -> Option<i64> {
    match r {
        Ok(n) => {
            touched(tcp && n > 0);
            Some(n as i64)
        }
        Err(e) if e == -EAGAIN && flags & MSG_DONTWAIT == 0 && !f.nonblocking() => None,
        Err(e) if e == -EFAULT => None,
        Err(e) => Some(e),
    }
}

/// writev в соединение или лог: части — одной записью (терминатор TLS отдаёт
/// записи rustls так).
fn writev(proc: &Process, mem: &Mem, fd: u64, iov: u64, count: u64) -> Option<i64> {
    if count > 1024 {
        return Some(-EINVAL);
    }
    let f = file(proc, fd)?;
    let r = (|| {
        let to = match &f.kind {
            FileKind::Log(stream) => Err(*stream),
            _ => Ok(stream_socket(&f, Fifo::Write)?),
        };
        // Список частей — один снимок: программа может менять его на ходу.
        // Длиннее, чем шлёт rustls, — редкость.
        let mut few = [0u8; 64 * 16];
        let mut many;
        let size = count as usize * 16;
        let raw = if size <= few.len() {
            &mut few[..size]
        } else {
            many = buffer(size)?;
            &mut many[..]
        };
        if !mem.read(iov, raw) {
            return None;
        }
        let parts = || {
            raw.as_chunks::<16>().0.iter().map(|c| {
                (
                    u64::from_le_bytes(c[..8].try_into().unwrap()),
                    u64::from_le_bytes(c[8..].try_into().unwrap()),
                )
            })
        };
        let (s, tcp) = match to {
            Ok(to) => to,
            Err(stream) => return write_log(proc, mem, &f, stream, parts()),
        };
        let total = parts().fold(0u64, |sum, (_, len)| sum.saturating_add(len));
        if total == 0 {
            return Some(0);
        }
        // Места спрашиваются подряд: часть продолжается с прошлого конца.
        let (mut next, mut base, mut len) = (parts(), 0u64, 0u64);
        let r = s.send_with(s.write_size(total), |out, _| {
            let mut at = 0;
            while at < out.len() {
                if len == 0 {
                    let Some(part) = next.next() else {
                        return false;
                    };
                    (base, len) = part;
                    continue;
                }
                let n = (len as usize).min(out.len() - at);
                if !mem.read_out(base, &mut out[at..at + n]) {
                    return false;
                }
                (base, len) = (base.wrapping_add(n as u64), len - n as u64);
                at += n;
            }
            true
        });
        sent(r, tcp, 0, &f)
    })();
    release(f);
    r
}

/// struct timespec из памяти программы, мкс (`None` — нет страницы или не
/// timespec: решит CPU 0).
fn read_timespec(mem: &Mem, addr: u64) -> Option<u64> {
    let mut b = [0u8; 16];
    if !mem.read(addr, &mut b) {
        return None;
    }
    let sec = i64::from_le_bytes(b[..8].try_into().ok()?);
    let nsec = i64::from_le_bytes(b[8..].try_into().ok()?);
    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
        return None;
    }
    Some(
        (sec as u64)
            .saturating_mul(1_000_000)
            .saturating_add(nsec as u64 / 1000),
    )
}

/// Регистрирует waker там, где ожидание должен прервать сигнал или выход
/// процесса. Сами они проверяются после этого ([`interrupted`]).
fn watch_signals(proc: &Process, sig: &ThreadSig, waker: &Waker) {
    sig.register_waiter(waker);
    proc.register_exit(waker);
}

/// Маска вызова — та, что у потока и так; иначе ему на CPU 0.
fn same_mask(mem: &Mem, sig: &ThreadSig, set: u64) -> Option<()> {
    if set == 0 {
        return Some(());
    }
    let mut b = [0u8; 8];
    (mem.read(set, &mut b) && u64::from_le_bytes(b) == sig.mask()).then_some(())
}

fn interrupted(proc: &Process, sig: &ThreadSig) -> bool {
    proc.exiting() || sig.deliverable() != 0
}

/// epoll_wait: готовые события сразу; ожидание — [`Waiting`] или, без него,
/// на CPU 0. Маску, которая отличается от маски потока, применяет CPU 0
/// ([`same_mask`]); такую же (у Bun — в каждом вызове) с очередями незачем.
#[allow(clippy::too_many_arguments)]
fn epoll(
    proc: &Process,
    sig: &ThreadSig,
    mem: &Mem,
    epfd: u64,
    events: u64,
    max: u64,
    timeout: Option<u64>,
    sigmask: u64,
    mut w: Option<&mut Waiting>,
) -> Option<i64> {
    if sigmask != 0 && !crate::smp::QUEUES {
        return None;
    }
    let mut wait = match w.as_mut().and_then(|w| w.state.take()) {
        Some(wait) => wait,
        None => {
            // Цикл событий (аудит F8): отдан CPU 0 (`None`) — там вход
            // отметится снова.
            proc.loop_enter(sig.tid, epfd);
            let deadline = timeout.map(|us| crate::time::uptime_us().saturating_add(us));
            Wait::new(Some(file(proc, epfd)?), deadline)
        }
    };
    let f = wait.file.clone()?;
    let mut registered = false;
    let r = loop {
        let FileKind::Epoll(ep) = &f.kind else {
            break Some(-EINVAL);
        };
        if max == 0 || max > 4096 {
            break Some(-EINVAL);
        }
        // Буфер событий у Bun — 12 КиБ, а тронуто из него начало: страниц
        // дальше может не быть никогда. Событий тогда — сколько влезет до
        // конца первой страницы; остальные отдаст следующий вызов.
        let fits = if mem.writable(events, max as usize * 12) {
            max
        } else {
            (4096 - events % 4096) / 12
        };
        if fits == 0 || !mem.writable(events, fits as usize * 12) {
            break None;
        }
        let Some((out, _)) = super::syscall::epoll_collect(ep, max.min(fits)) else {
            break None;
        };
        if !out.is_empty() {
            break Some(if mem.write(events, &out) {
                (out.len() / 12) as i64
            } else {
                -EFAULT
            });
        }
        if timeout == Some(0) || wait.expired() {
            break Some(0);
        }
        let Some(w) = w.as_mut() else { break None };
        if interrupted(proc, sig) {
            break None;
        }
        if registered {
            w.sleep(wait);
            release(f);
            return None;
        }
        // Сначала регистрация, потом проверка: изменение между ними разбудит
        // ожидание.
        let mut pass = super::poll::Pass::default();
        super::poll::register(&f, &w.waker, &mut pass);
        if pass.short() {
            break None;
        }
        watch_signals(proc, sig, &w.waker);
        wait.arm(&w.waker);
        registered = true;
    };
    release(f);
    if r.is_some() {
        proc.loop_leave(sig.tid);
    } else if let Some(w) = w {
        return w.hand_over(wait);
    }
    wait.done();
    r
}

/// poll с большим набором — на CPU 0. Клиент базы (libpq, mysqlnd) ждёт
/// ответа на каждый запрос с одним.
const POLL_FDS: usize = 4;
const POLLNVAL: u16 = 0x20;

/// Просмотр набора `poll`: без `waker` — revents и число готовых, с ним —
/// подписка. Дескриптор ищется каждый раз, как на CPU 0. Второе — на обход
/// вложенных epoll не хватило кучи.
fn look(proc: &Process, set: &mut [u8], waker: Option<&Waker>) -> (i64, bool) {
    let always = (super::poll::EPOLLERR | super::poll::EPOLLHUP) as u16;
    let mut pass = super::poll::Pass::default();
    let mut ready = 0;
    for e in set.as_chunks_mut::<8>().0 {
        let fd = i32::from_le_bytes([e[0], e[1], e[2], e[3]]);
        let events = u16::from_le_bytes([e[4], e[5]]);
        let f = u64::try_from(fd).ok().and_then(|fd| file(proc, fd));
        if let Some(waker) = waker {
            if let Some(f) = f {
                super::poll::register(&f, waker, &mut pass);
                release(f);
            }
            continue;
        }
        let revents = match f {
            Some(f) => {
                let r = super::poll::readiness(&f, &mut pass) as u16 & (events | always);
                release(f);
                r
            }
            None if fd < 0 => 0,
            None => POLLNVAL,
        };
        e[6..].copy_from_slice(&revents.to_le_bytes());
        ready += i64::from(revents != 0);
    }
    (ready, pass.short())
}

/// poll: `struct pollfd { fd i32, events i16, revents i16 }`. Биты POLL*
/// совпадают с младшими битами EPOLL*. Набор — копия, снятая в начале:
/// программа может менять свой, пока поток ждёт.
fn poll(
    proc: &Process,
    sig: &ThreadSig,
    mem: &Mem,
    fds: u64,
    nfds: u64,
    timeout: Option<u64>,
    mut w: Option<&mut Waiting>,
) -> Option<i64> {
    let count = nfds as usize;
    if nfds == 0 || nfds > POLL_FDS as u64 || !mem.writable(fds, count * 8) {
        // Ждавший вызов продолжит CPU 0: страницу массива отобрали.
        if let Some(w) = w
            && let Some(wait) = w.state.take()
        {
            return w.hand_over(wait);
        }
        return None;
    }
    let mut wait = match w.as_mut().and_then(|w| w.state.take()) {
        Some(wait) => wait,
        None => {
            let deadline = timeout.map(|us| crate::time::uptime_us().saturating_add(us));
            let mut wait = Wait::new(None, deadline);
            if !mem.read(fds, &mut wait.polled[..count * 8]) {
                return None;
            }
            wait
        }
    };
    let mut registered = false;
    loop {
        let set = &mut wait.polled[..count * 8];
        let (ready, short) = look(proc, set, None);
        if ready > 0 || (!short && (timeout == Some(0) || wait.expired())) {
            // Только revents: fd и events программа могла поменять.
            for (i, e) in wait.polled[..count * 8].as_chunks::<8>().0.iter().enumerate() {
                mem.write(fds + i as u64 * 8 + 6, &e[6..]);
            }
            wait.done();
            return Some(ready);
        }
        let w = w.as_mut()?;
        if short || interrupted(proc, sig) {
            return w.hand_over(wait);
        }
        if registered {
            w.sleep(wait);
            return None;
        }
        // Сначала подписка, потом проверка: изменение между ними разбудит.
        if look(proc, &mut wait.polled[..count * 8], Some(&w.waker)).1 {
            return w.hand_over(wait);
        }
        watch_signals(proc, sig, &w.waker);
        wait.arm(&w.waker);
        registered = true;
    }
}

const CLOCK_REALTIME: u64 = 0;
const CLOCK_MONOTONIC: u64 = 1;
const CLOCK_BOOTTIME: u64 = 7;
const TIMER_ABSTIME: u64 = 1;

/// Сон не дольше этого поток ждёт на месте, мкс: снять его с ядра и вернуть
/// дороже. Время идёт в счёт программы, как и любой вызов здесь.
const NAP_US: u64 = 5;
/// Более долгий сон кончается не раньше срока, но может на столько позже, мкс
/// (`timerslack_ns` обычного потока Linux). Go под нагрузкой спит по 20 мкс
/// без перерыва, и без допуска каждый такой сон будил бы CPU 0.
const SLEEP_SLACK_US: u64 = 50;

/// Сон до срока. Прерванный сигналом продолжает CPU 0 с тем же сроком: он же
/// отвечает `EINTR` и пишет остаток.
fn nanosleep(
    proc: &Process,
    sig: &ThreadSig,
    mem: &Mem,
    req: u64,
    absolute: bool,
    w: Option<&mut Waiting>,
) -> Option<i64> {
    let w = w?;
    let mut wait = match w.state.take() {
        Some(wait) => wait,
        None => {
            let now = crate::time::uptime_us();
            let us = read_timespec(mem, req)?;
            let until = if absolute { us } else { now.saturating_add(us) };
            if until <= now.saturating_add(NAP_US) {
                while crate::time::uptime_us() < until {
                    core::hint::spin_loop();
                }
                return Some(0);
            }
            Wait::new(None, Some(until.saturating_add(SLEEP_SLACK_US)))
        }
    };
    watch_signals(proc, sig, &w.waker);
    wait.arm(&w.waker);
    if wait.expired() {
        wait.done();
        return Some(0);
    }
    if interrupted(proc, sig) {
        return w.hand_over(wait);
    }
    w.sleep(wait);
    None
}

const FUTEX_WAIT: u32 = 0;
const FUTEX_WAKE: u32 = 1;
const FUTEX_WAIT_BITSET: u32 = 9;
const FUTEX_WAKE_BITSET: u32 = 10;
const FUTEX_PRIVATE_FLAG: u32 = 128;
const FUTEX_CLOCK_REALTIME: u32 = 256;

/// futex: пробуждение здесь; ожидание — отказ `EAGAIN`, если значение уже
/// другое, иначе [`Waiting`] или, без него, на CPU 0.
#[allow(clippy::too_many_arguments)]
fn futex(
    proc: &Process,
    sig: &ThreadSig,
    mem: &Mem,
    addr: u64,
    op: u32,
    val: u32,
    timeout: u64,
    bitset: u32,
    w: Option<&mut Waiting>,
) -> Option<i64> {
    let cmd = op & !(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME);
    match cmd {
        FUTEX_WAKE => Some(i64::from(super::futex::wake(proc.pid, addr, val, u32::MAX))),
        FUTEX_WAKE_BITSET if bitset != 0 => {
            Some(i64::from(super::futex::wake(proc.pid, addr, val, bitset)))
        }
        FUTEX_WAIT | FUTEX_WAIT_BITSET if cmd == FUTEX_WAIT || bitset != 0 => {
            if addr % 4 != 0 {
                return None;
            }
            let word = |mem: &Mem| mem.word(addr);
            let mut w = w;
            let mut wait = match w.as_mut().and_then(|w| w.state.take()) {
                Some(wait) => wait,
                None => {
                    if word(mem)? != val {
                        return Some(-EAGAIN);
                    }
                    let w = w.as_mut()?;
                    // Срок: FUTEX_WAIT — относительный, FUTEX_WAIT_BITSET —
                    // абсолютный по CLOCK_MONOTONIC (время от старта); по
                    // CLOCK_REALTIME — на CPU 0.
                    let deadline = match timeout {
                        0 => None,
                        _ if op & FUTEX_CLOCK_REALTIME != 0 => return None,
                        ts => {
                            let us = read_timespec(mem, ts)?;
                            Some(if cmd == FUTEX_WAIT {
                                crate::time::uptime_us().saturating_add(us)
                            } else {
                                us
                            })
                        }
                    };
                    let bitset = if cmd == FUTEX_WAIT { u32::MAX } else { bitset };
                    let mut wait = Wait::new(None, deadline);
                    wait.futex = Some(super::futex::park(proc.pid, addr, bitset, w.waker.clone()));
                    // Будящий мог сменить слово до постановки: проверка после
                    // неё (как на CPU 0).
                    if word(mem) != Some(val) {
                        let woken = wait.done();
                        return Some(if woken { 0 } else { -EAGAIN });
                    }
                    metrics::FUTEX_SLEEPS.inc();
                    wait
                }
            };
            let w = w?;
            watch_signals(proc, sig, &w.waker);
            wait.arm(&w.waker);
            if let Some(entry) = &wait.futex {
                entry.watch(&w.waker);
            }
            let woken = wait.futex.as_ref().is_some_and(super::futex::Parked::woken);
            let expired = wait.expired();
            if !woken && !expired && !interrupted(proc, sig) {
                w.sleep(wait);
                return None;
            }
            if wait.since != 0 {
                metrics::FUTEX_SLEEP_US.add(crate::time::uptime_us().saturating_sub(wait.since));
            }
            // Снятие с таблицы решает: разбуженный до него — разбужен.
            if wait.futex.take().is_some_and(super::futex::Parked::finish) {
                wait.done();
                return Some(0);
            }
            if expired {
                wait.done();
                return Some(-ETIMEDOUT);
            }
            w.hand_over(wait)
        }
        _ => None,
    }
}

/// Страница по обращению на этом ядре: `true` — страница есть, поток
/// продолжает. `false` — решает CPU 0, как раньше (пространство занято —
/// там может ждать вывод этого ядра, `smp::evict`; недопустимое обращение —
/// сигнал).
///
/// # Safety
/// Как у [`syscall`].
pub unsafe fn page_fault(owner: Owner, addr: u64, error: u64) -> bool {
    if owner.proc.is_null() {
        return false;
    }
    // SAFETY: см. контракт.
    let proc = unsafe { &*owner.proc };
    if proc.exiting() {
        return false;
    }
    // Только «страницы нет»: нарушение прав и устаревший TLB — на CPU 0.
    // Иначе `handle_fault` для уже отображённой страницы сбрасывает TLB и
    // велит повторить, и ядро крутится «отказ — лок — повтор», не давая
    // CPU 0 взять пространство.
    if error & 1 != 0 {
        return false;
    }
    let Some(mut space) = proc.space.try_lock() else {
        return false;
    };
    if space.is_mapped(addr) {
        return false;
    }
    // Отказ в памяти — дело CPU 0, иначе он посчитан дважды.
    if space.may_refuse() {
        return false;
    }
    // Порции `/data` ждут на CPU 0.
    if error & 2 != 0
        && space
            .write_owner(addr)
            .is_some_and(|o| crate::volume::must_wait(&o))
    {
        return false;
    }
    let ok = space
        .handle_fault(addr, error & 2 != 0, error & 16 != 0)
        .is_ok();
    if ok {
        metrics::AP_PAGE_FAULTS.inc();
    }
    ok
}

/// Файлы, последнюю ссылку на которые отпустило другое ядро: закрывает CPU 0.
static DEFERRED: IrqMutex<Vec<OpenFile>> = IrqMutex::new("ap deferred files", Vec::new());
static HAS_DEFERRED: AtomicBool = AtomicBool::new(false);

/// Отпускает ссылку на файл: если она последняя (дескриптор закрыли, пока
/// шёл вызов), сам файл закроет CPU 0 — кроме обычного файла дерева.
fn release(f: Arc<OpenFile>) {
    if let Some(file) = Arc::into_inner(f).filter(|f| !f.is_light()) {
        DEFERRED.lock().push(file);
        HAS_DEFERRED.store(true, Ordering::Release);
        crate::smp::notify_bsp();
    }
}

/// CPU 0: закрыть файлы, отпущенные другими ядрами.
pub fn drain() {
    if HAS_DEFERRED.swap(false, Ordering::AcqRel) {
        let files = core::mem::take(&mut *DEFERRED.lock());
        drop(files);
    }
}
